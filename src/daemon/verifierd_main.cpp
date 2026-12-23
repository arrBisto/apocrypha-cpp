#include "apocrypha/types.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <capstone/capstone.h>
#include <symengine/cwrapper.h>
#include <unicorn/unicorn.h>

namespace {

using namespace apocrypha;

constexpr uint64_t EMU_TIMEOUT_USEC = 250000ULL;
constexpr size_t   EMU_PAGE_SIZE    = 4096U;
constexpr size_t   EMU_CODE_MAP_SZ  = 64U * 1024U;
constexpr size_t   EMU_STACK_MAP_SZ = 64U * 1024U;
constexpr int32_t  CLIENT_IO_MS     = 500;

std::atomic<bool> g_running{true};

void signal_handler(int /*signum*/) noexcept {
    g_running.store(false);
}

uint64_t align_down_page(uint64_t addr) noexcept {
    return addr & ~static_cast<uint64_t>(EMU_PAGE_SIZE - 1U);
}

uint64_t align_up_page(uint64_t size) noexcept {
    const uint64_t mask = static_cast<uint64_t>(EMU_PAGE_SIZE - 1U);
    return (size + mask) & ~mask;
}

class BasicGuard {
public:
    BasicGuard() noexcept : ptr_(basic_new_heap()) {}
    ~BasicGuard() noexcept {
        if (ptr_ != nullptr) {
            basic_free_heap(ptr_);
            ptr_ = nullptr;
        }
    }
    BasicGuard(const BasicGuard&) = delete;
    BasicGuard& operator=(const BasicGuard&) = delete;

    [[nodiscard]] bool valid() const noexcept { return ptr_ != nullptr; }
    [[nodiscard]] basic_struct* ptr() noexcept { return ptr_; }
    [[nodiscard]] const basic_struct* cptr() const noexcept { return ptr_; }

private:
    basic_struct* ptr_ = nullptr;
};

class FdGuard {
public:
    explicit FdGuard(int fd) noexcept : fd_(fd) {}
    ~FdGuard() noexcept {
        if (fd_ >= 0) {
            (void)::close(fd_);
        }
    }
    FdGuard(const FdGuard&) = delete;
    FdGuard& operator=(const FdGuard&) = delete;
    [[nodiscard]] int get() const noexcept { return fd_; }

private:
    int fd_ = -1;
};

bool send_all_poll(int fd, const uint8_t* data, size_t size) noexcept {
    size_t sent = 0U;
    while (sent < size) {
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        const int prc = ::poll(&pfd, 1, CLIENT_IO_MS);
        if (prc <= 0) {
            if (prc < 0 && errno == EINTR) {
                continue;
            }
            return false;
        }
        const ssize_t n = ::send(fd, data + sent, size - sent, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
                continue;
            }
            return false;
        }
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool recv_all_poll(int fd, uint8_t* data, size_t size) noexcept {
    size_t received = 0U;
    while (received < size) {
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        const int prc = ::poll(&pfd, 1, CLIENT_IO_MS);
        if (prc <= 0) {
            if (prc < 0 && errno == EINTR) {
                continue;
            }
            return false;
        }
        const ssize_t n = ::recv(fd, data + received, size - received, 0);
        if (n <= 0) {
            if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
                continue;
            }
            return false;
        }
        received += static_cast<size_t>(n);
    }
    return true;
}

bool send_response(
    int fd,
    VerifierOpcode opcode,
    ApocryphaStatus status,
    std::span<const uint8_t> payload
) noexcept {
    VerifierPacketHeader hdr{};
    hdr.magic = IPC_MAGIC;
    hdr.version = FORMAT_VERSION;
    hdr.opcode = static_cast<uint16_t>(opcode);
    hdr.status = static_cast<int32_t>(status);
    hdr.payload_length = static_cast<uint32_t>(payload.size());

    if (!send_all_poll(fd, reinterpret_cast<const uint8_t*>(&hdr), sizeof(hdr))) {
        return false;
    }
    if (!payload.empty()) {
        return send_all_poll(fd, payload.data(), payload.size());
    }
    return true;
}

std::string_view trim_sv(std::string_view sv) noexcept {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\n' || sv.front() == '\r')) {
        sv.remove_prefix(1U);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\n' || sv.back() == '\r')) {
        sv.remove_suffix(1U);
    }
    return sv;
}

// ------------------------------------------------------------------------------
// OP_MATH_SIMPLIFY (SymEngine C wrapper: zero exceptions, zero RTTI)
// Supports arbitrary symbolic expressions plus "diff(<expr>, <var>)"
// ------------------------------------------------------------------------------
ApocryphaStatus handle_math_simplify(
    std::span<const uint8_t> req,
    std::vector<uint8_t>* out_payload
) noexcept {
    const std::string expr_str = std::string(trim_sv(std::string_view(
        reinterpret_cast<const char*>(req.data()),
        req.size()
    )));
    if (expr_str.empty()) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    BasicGuard parsed{};
    BasicGuard result{};
    if (!parsed.valid() || !result.valid()) {
        return ApocryphaStatus::ERR_OUT_OF_SPACE;
    }

    if (expr_str.size() > 6U && expr_str.compare(0U, 5U, "diff(") == 0 && expr_str.back() == ')') {
        const std::string inner = expr_str.substr(5U, expr_str.size() - 6U);
        const size_t comma = inner.rfind(',');
        if (comma == std::string::npos) {
            return ApocryphaStatus::ERR_INVALID_ARG;
        }
        const std::string body(trim_sv(std::string_view(inner.data(), comma)));
        const std::string var(trim_sv(std::string_view(inner.data() + comma + 1U, inner.size() - comma - 1U)));
        if (body.empty() || var.empty()) {
            return ApocryphaStatus::ERR_INVALID_ARG;
        }
        if (basic_parse(parsed.ptr(), body.c_str()) != SYMENGINE_NO_EXCEPTION) {
            return ApocryphaStatus::ERR_VERIFICATION_FAILED;
        }
        BasicGuard sym{};
        if (!sym.valid()) {
            return ApocryphaStatus::ERR_OUT_OF_SPACE;
        }
        if (symbol_set(sym.ptr(), var.c_str()) != SYMENGINE_NO_EXCEPTION) {
            return ApocryphaStatus::ERR_VERIFICATION_FAILED;
        }
        if (basic_diff(result.ptr(), parsed.cptr(), sym.cptr()) != SYMENGINE_NO_EXCEPTION) {
            return ApocryphaStatus::ERR_VERIFICATION_FAILED;
        }
    } else {
        if (basic_parse(parsed.ptr(), expr_str.c_str()) != SYMENGINE_NO_EXCEPTION) {
            return ApocryphaStatus::ERR_VERIFICATION_FAILED;
        }
        if (basic_expand(result.ptr(), parsed.cptr()) != SYMENGINE_NO_EXCEPTION) {
            return ApocryphaStatus::ERR_VERIFICATION_FAILED;
        }
    }

    char* formatted = basic_str(result.cptr());
    if (formatted == nullptr) {
        return ApocryphaStatus::ERR_VERIFICATION_FAILED;
    }
    const size_t len = std::strlen(formatted);
    out_payload->assign(
        reinterpret_cast<const uint8_t*>(formatted),
        reinterpret_cast<const uint8_t*>(formatted) + len
    );
    std::free(formatted);
    return ApocryphaStatus::OK;
}

// ------------------------------------------------------------------------------
// OP_MATH_VERIFY (SymEngine symbolic equivalence: expand(lhs - rhs) == 0)
// ------------------------------------------------------------------------------
ApocryphaStatus handle_math_verify(
    std::span<const uint8_t> req,
    std::vector<uint8_t>* out_payload
) noexcept {
    if (req.size() < sizeof(uint32_t) * 2U) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    const uint8_t* p = req.data();
    size_t rem = req.size();

    uint32_t lhs_len = 0U;
    std::memcpy(&lhs_len, p, sizeof(uint32_t));
    p += sizeof(uint32_t);
    rem -= sizeof(uint32_t);
    if (lhs_len > rem) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }
    const std::string lhs(reinterpret_cast<const char*>(p), lhs_len);
    p += lhs_len;
    rem -= lhs_len;

    if (rem < sizeof(uint32_t)) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }
    uint32_t rhs_len = 0U;
    std::memcpy(&rhs_len, p, sizeof(uint32_t));
    p += sizeof(uint32_t);
    rem -= sizeof(uint32_t);
    if (rhs_len > rem) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }
    const std::string rhs(reinterpret_cast<const char*>(p), rhs_len);

    BasicGuard b_lhs{};
    BasicGuard b_rhs{};
    BasicGuard b_diff{};
    BasicGuard b_exp{};
    BasicGuard b_zero{};
    if (!b_lhs.valid() || !b_rhs.valid() || !b_diff.valid() || !b_exp.valid() || !b_zero.valid()) {
        return ApocryphaStatus::ERR_OUT_OF_SPACE;
    }

    if (basic_parse(b_lhs.ptr(), lhs.c_str()) != SYMENGINE_NO_EXCEPTION ||
        basic_parse(b_rhs.ptr(), rhs.c_str()) != SYMENGINE_NO_EXCEPTION) {
        return ApocryphaStatus::ERR_VERIFICATION_FAILED;
    }

    integer_set_si(b_zero.ptr(), 0);
    if (basic_sub(b_diff.ptr(), b_lhs.cptr(), b_rhs.cptr()) != SYMENGINE_NO_EXCEPTION ||
        basic_expand(b_exp.ptr(), b_diff.cptr()) != SYMENGINE_NO_EXCEPTION) {
        return ApocryphaStatus::ERR_VERIFICATION_FAILED;
    }

    const int is_eq = basic_eq(b_exp.cptr(), b_zero.cptr());
    out_payload->assign(1U, is_eq != 0 ? 1U : 0U);
    return ApocryphaStatus::OK;
}

// ------------------------------------------------------------------------------
// OP_ASM_DISASM (Capstone: ARM64 & x86_64)
// ------------------------------------------------------------------------------
ApocryphaStatus handle_asm_disasm(
    std::span<const uint8_t> req,
    std::vector<uint8_t>* out_payload
) noexcept {
    if (req.size() < sizeof(AsmDisasmRequestHeader)) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    AsmDisasmRequestHeader hdr{};
    std::memcpy(&hdr, req.data(), sizeof(hdr));
    const uint8_t* code = req.data() + sizeof(hdr);
    const size_t avail = req.size() - sizeof(hdr);
    if (hdr.code_length == 0U || hdr.code_length > avail) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    cs_arch arch = CS_ARCH_X86;
    cs_mode mode = CS_MODE_64;
    if (static_cast<AsmArch>(hdr.arch) == AsmArch::ARM64) {
#if defined(CS_API_MAJOR) && CS_API_MAJOR >= 6
        arch = CS_ARCH_AARCH64;
#else
        arch = CS_ARCH_ARM64;
#endif
        mode = CS_MODE_ARM;
    } else if (static_cast<AsmArch>(hdr.arch) != AsmArch::X86_64) {
        return ApocryphaStatus::ERR_NOT_SUPPORTED;
    }

    csh handle = 0U;
    if (cs_open(arch, mode, &handle) != CS_ERR_OK) {
        return ApocryphaStatus::ERR_VERIFICATION_FAILED;
    }

    (void)cs_option(handle, CS_OPT_DETAIL, CS_OPT_OFF);

    cs_insn* insn = nullptr;
    const size_t count = cs_disasm(
        handle,
        code,
        hdr.code_length,
        hdr.base_address,
        hdr.max_insns,
        &insn
    );

    if (count == 0U) {
        (void)cs_close(&handle);
        return ApocryphaStatus::ERR_VERIFICATION_FAILED;
    }

    std::string listing{};
    listing.reserve(count * 48U);
    char line_buf[256]{};
    for (size_t i = 0U; i < count; ++i) {
        const int written = std::snprintf(
            line_buf,
            sizeof(line_buf),
            "0x%llx:\t%s\t%s\n",
            static_cast<unsigned long long>(insn[i].address),
            insn[i].mnemonic,
            insn[i].op_str
        );
        if (written > 0) {
            const size_t add_len = std::min(static_cast<size_t>(written), sizeof(line_buf) - 1U);
            listing.append(line_buf, add_len);
        }
    }

    cs_free(insn, count);
    (void)cs_close(&handle);

    out_payload->assign(
        reinterpret_cast<const uint8_t*>(listing.data()),
        reinterpret_cast<const uint8_t*>(listing.data()) + listing.size()
    );
    return ApocryphaStatus::OK;
}

// ------------------------------------------------------------------------------
// OP_ASM_EMULATE (Unicorn CPU Sandbox: ARM64 & x86_64, max_insns <= 10000)
// ------------------------------------------------------------------------------
struct EmuCountContext {
    uint32_t insns = 0U;
};

void emu_code_hook(uc_engine* /*uc*/, uint64_t /*address*/, uint32_t /*size*/, void* user_data) noexcept {
    auto* ctx = static_cast<EmuCountContext*>(user_data);
    if (ctx != nullptr) {
        ++ctx->insns;
    }
}

ApocryphaStatus handle_asm_emulate(
    std::span<const uint8_t> req,
    std::vector<uint8_t>* out_payload
) noexcept {
    if (req.size() < sizeof(AsmEmulateRequestHeader)) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    AsmEmulateRequestHeader hdr{};
    std::memcpy(&hdr, req.data(), sizeof(hdr));
    const uint8_t* code = req.data() + sizeof(hdr);
    const size_t avail = req.size() - sizeof(hdr);
    if (hdr.code_length == 0U || hdr.code_length > avail) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    const uint32_t max_insns = (hdr.max_insns == 0U || hdr.max_insns > DEFAULT_MAX_EMULATION_INSNS)
        ? DEFAULT_MAX_EMULATION_INSNS
        : hdr.max_insns;

    const AsmArch target = static_cast<AsmArch>(hdr.arch);
    uc_arch uarch = UC_ARCH_X86;
    uc_mode umode = UC_MODE_64;
    if (target == AsmArch::ARM64) {
        uarch = UC_ARCH_ARM64;
        umode = UC_MODE_ARM;
    } else if (target != AsmArch::X86_64) {
        return ApocryphaStatus::ERR_NOT_SUPPORTED;
    }

    uc_engine* uc = nullptr;
    uc_err err = uc_open(uarch, umode, &uc);
    if (err != UC_ERR_OK || uc == nullptr) {
        return ApocryphaStatus::ERR_VERIFICATION_FAILED;
    }

    const uint64_t code_base = align_down_page(hdr.base_address > 0U ? hdr.base_address : 0x1000000ULL);
    const uint64_t code_map_sz = std::max<uint64_t>(EMU_CODE_MAP_SZ, align_up_page(hdr.code_length));
    const uint64_t start_pc = hdr.base_address > 0U ? hdr.base_address : code_base;

    err = uc_mem_map(uc, code_base, static_cast<size_t>(code_map_sz), UC_PROT_READ | UC_PROT_EXEC);
    if (err != UC_ERR_OK) {
        (void)uc_close(uc);
        return ApocryphaStatus::ERR_VERIFICATION_FAILED;
    }

    err = uc_mem_write(uc, start_pc, code, hdr.code_length);
    if (err != UC_ERR_OK) {
        (void)uc_close(uc);
        return ApocryphaStatus::ERR_VERIFICATION_FAILED;
    }

    const uint64_t stack_base = align_down_page(hdr.stack_address > 0U ? hdr.stack_address : 0x2000000ULL);
    if (stack_base != code_base) {
        err = uc_mem_map(uc, stack_base, EMU_STACK_MAP_SZ, UC_PROT_READ | UC_PROT_WRITE);
        if (err != UC_ERR_OK) {
            (void)uc_close(uc);
            return ApocryphaStatus::ERR_VERIFICATION_FAILED;
        }
    }
    const uint64_t sp = stack_base + EMU_STACK_MAP_SZ - 16ULL;

    if (target == AsmArch::ARM64) {
        (void)uc_reg_write(uc, UC_ARM64_REG_SP, &sp);
        (void)uc_reg_write(uc, UC_ARM64_REG_X0, &hdr.initial_reg0);
        (void)uc_reg_write(uc, UC_ARM64_REG_X1, &hdr.initial_reg1);
    } else {
        (void)uc_reg_write(uc, UC_X86_REG_RSP, &sp);
        (void)uc_reg_write(uc, UC_X86_REG_RDI, &hdr.initial_reg0);
        (void)uc_reg_write(uc, UC_X86_REG_RSI, &hdr.initial_reg1);
    }

    EmuCountContext count_ctx{};
    uc_hook hook_handle = 0U;
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#endif
    void* hook_cb = reinterpret_cast<void*>(&emu_code_hook);
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
    (void)uc_hook_add(
        uc,
        &hook_handle,
        UC_HOOK_CODE,
        hook_cb,
        &count_ctx,
        start_pc,
        start_pc + hdr.code_length
    );

    err = uc_emu_start(uc, start_pc, start_pc + hdr.code_length, EMU_TIMEOUT_USEC, max_insns);

    AsmEmulateResponsePayload resp{};
    resp.insns_executed = count_ctx.insns;
    resp.uc_error_code = static_cast<uint32_t>(err);

    if (target == AsmArch::ARM64) {
        (void)uc_reg_read(uc, UC_ARM64_REG_PC, &resp.final_pc);
        (void)uc_reg_read(uc, UC_ARM64_REG_X0, &resp.return_value);
        (void)uc_reg_read(uc, UC_ARM64_REG_X1, &resp.reg1_value);
    } else {
        (void)uc_reg_read(uc, UC_X86_REG_RIP, &resp.final_pc);
        (void)uc_reg_read(uc, UC_X86_REG_RAX, &resp.return_value);
        (void)uc_reg_read(uc, UC_X86_REG_RBX, &resp.reg1_value);
    }

    (void)uc_close(uc);

    out_payload->resize(sizeof(resp));
    std::memcpy(out_payload->data(), &resp, sizeof(resp));
    return (err == UC_ERR_OK) ? ApocryphaStatus::OK : ApocryphaStatus::ERR_VERIFICATION_FAILED;
}

void handle_client(int client_fd) noexcept {
    VerifierPacketHeader req_hdr{};
    if (!recv_all_poll(client_fd, reinterpret_cast<uint8_t*>(&req_hdr), sizeof(req_hdr))) {
        return;
    }

    if (req_hdr.magic != IPC_MAGIC || req_hdr.version != FORMAT_VERSION ||
        req_hdr.payload_length > MAX_IPC_PAYLOAD_BYTES) {
        (void)send_response(client_fd, VerifierOpcode::OP_PING, ApocryphaStatus::ERR_PROTOCOL, {});
        return;
    }

    std::vector<uint8_t> req_payload{};
    if (req_hdr.payload_length > 0U) {
        req_payload.resize(req_hdr.payload_length);
        if (!recv_all_poll(client_fd, req_payload.data(), req_hdr.payload_length)) {
            return;
        }
    }

    const VerifierOpcode opcode = static_cast<VerifierOpcode>(req_hdr.opcode);
    std::vector<uint8_t> resp_payload{};
    ApocryphaStatus status = ApocryphaStatus::ERR_NOT_SUPPORTED;

    switch (opcode) {
        case VerifierOpcode::OP_PING:
            status = ApocryphaStatus::OK;
            break;
        case VerifierOpcode::OP_MATH_SIMPLIFY:
            status = handle_math_simplify(req_payload, &resp_payload);
            break;
        case VerifierOpcode::OP_MATH_VERIFY:
            status = handle_math_verify(req_payload, &resp_payload);
            break;
        case VerifierOpcode::OP_ASM_DISASM:
            status = handle_asm_disasm(req_payload, &resp_payload);
            break;
        case VerifierOpcode::OP_ASM_EMULATE:
            status = handle_asm_emulate(req_payload, &resp_payload);
            break;
    }

    (void)send_response(client_fd, opcode, status, resp_payload);
}

std::string build_socket_path(std::string_view workspace_dir) {
    std::string out(workspace_dir);
    if (!out.empty() && out.back() != '/') {
        out.push_back('/');
    }
    out.append(VERIFIER_SOCK_NAME.data(), VERIFIER_SOCK_NAME.size());
    return out;
}

} // namespace

int main(int argc, char** argv) {
    std::string workspace_dir = ".";
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if ((arg == "--workspace" || arg == "-w") && i + 1 < argc) {
            workspace_dir = argv[++i];
        }
    }

    const std::string sock_path = build_socket_path(workspace_dir);
    struct sockaddr_un addr{};
    if (sock_path.size() >= sizeof(addr.sun_path)) {
        std::fprintf(stderr, "apocrypha-verifierd: socket path exceeds sun_path limit\n");
        return 1;
    }

    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);
    std::signal(SIGPIPE, SIG_IGN);

    const int server_fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (server_fd < 0) {
        std::fprintf(stderr, "apocrypha-verifierd: socket() failed (%s)\n", std::strerror(errno));
        return 1;
    }
    FdGuard server_guard(server_fd);

    const int flags = ::fcntl(server_fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)::fcntl(server_fd, F_SETFL, flags | O_NONBLOCK);
    }

    (void)::unlink(sock_path.c_str());

    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, sock_path.data(), sock_path.size());
    addr.sun_path[sock_path.size()] = '\0';

    if (::bind(server_fd, reinterpret_cast<const struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        std::fprintf(stderr, "apocrypha-verifierd: bind(%s) failed (%s)\n", sock_path.c_str(), std::strerror(errno));
        return 1;
    }

    if (::listen(server_fd, 32) != 0) {
        std::fprintf(stderr, "apocrypha-verifierd: listen() failed (%s)\n", std::strerror(errno));
        (void)::unlink(sock_path.c_str());
        return 1;
    }

    std::fprintf(stdout, "apocrypha-verifierd listening on %s\n", sock_path.c_str());
    std::fflush(stdout);

    while (g_running.load()) {
        struct pollfd pfd{};
        pfd.fd = server_fd;
        pfd.events = POLLIN;
        const int prc = ::poll(&pfd, 1, 200);
        if (prc <= 0) {
            continue;
        }

        const int client_fd = ::accept(server_fd, nullptr, nullptr);
        if (client_fd < 0) {
            continue;
        }
        FdGuard client_guard(client_fd);
        handle_client(client_fd);
    }

    (void)::unlink(sock_path.c_str());
    return 0;
}
