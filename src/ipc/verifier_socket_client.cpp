#include "apocrypha/ipc_client.hpp"

#include <cerrno>
#include <cstring>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace apocrypha {

namespace {

std::string build_socket_path(std::string_view workspace_dir) {
    std::string out{};
    out.reserve(workspace_dir.size() + 1U + VERIFIER_SOCK_NAME.size());
    out.append(workspace_dir.data(), workspace_dir.size());
    if (!out.empty() && out.back() != '/') {
        out.push_back('/');
    }
    out.append(VERIFIER_SOCK_NAME.data(), VERIFIER_SOCK_NAME.size());
    return out;
}

class SocketFdGuard {
public:
    explicit SocketFdGuard(int fd) noexcept : fd_(fd) {}
    ~SocketFdGuard() noexcept {
        if (fd_ >= 0) {
            (void)::close(fd_);
        }
    }
    SocketFdGuard(const SocketFdGuard&) = delete;
    SocketFdGuard& operator=(const SocketFdGuard&) = delete;
    [[nodiscard]] int get() const noexcept { return fd_; }
    int release() noexcept {
        const int tmp = fd_;
        fd_ = -1;
        return tmp;
    }

private:
    int fd_ = -1;
};

} // namespace

VerifierSocketClient::~VerifierSocketClient() noexcept = default;

VerifierSocketClient::VerifierSocketClient(VerifierSocketClient&& other) noexcept
    : socket_path_(std::move(other.socket_path_)),
      timeout_ms_(other.timeout_ms_),
      last_error_(other.last_error_) {}

VerifierSocketClient& VerifierSocketClient::operator=(VerifierSocketClient&& other) noexcept {
    if (this != &other) {
        socket_path_ = std::move(other.socket_path_);
        timeout_ms_ = other.timeout_ms_;
        last_error_ = other.last_error_;
    }
    return *this;
}

void VerifierSocketClient::set_error(ApocryphaStatus code, int32_t err, std::string_view msg) noexcept {
    last_error_ = ApocryphaError::make(code, err, msg);
}

ApocryphaStatus VerifierSocketClient::configure_workspace(
    std::string_view workspace_dir,
    int32_t timeout_ms
) noexcept {
    if (workspace_dir.empty()) {
        set_error(ApocryphaStatus::ERR_INVALID_ARG, 0, "workspace_dir must not be empty");
        return ApocryphaStatus::ERR_INVALID_ARG;
    }
    return configure_socket_path(build_socket_path(workspace_dir), timeout_ms);
}

ApocryphaStatus VerifierSocketClient::configure_socket_path(
    std::string_view socket_path,
    int32_t timeout_ms
) noexcept {
    if (socket_path.empty()) {
        set_error(ApocryphaStatus::ERR_INVALID_ARG, 0, "socket_path must not be empty");
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    struct sockaddr_un addr{};
    if (socket_path.size() >= sizeof(addr.sun_path)) {
        set_error(ApocryphaStatus::ERR_LIMIT_EXCEEDED, 0, "Unix domain socket path exceeds sun_path limit");
        return ApocryphaStatus::ERR_LIMIT_EXCEEDED;
    }

    socket_path_ = std::string(socket_path);
    timeout_ms_ = timeout_ms > 0 ? timeout_ms : DEFAULT_IPC_TIMEOUT_MS;
    last_error_ = ApocryphaError{};
    return ApocryphaStatus::OK;
}

void VerifierSocketClient::set_timeout_ms(int32_t timeout_ms) noexcept {
    timeout_ms_ = timeout_ms > 0 ? timeout_ms : DEFAULT_IPC_TIMEOUT_MS;
}

ApocryphaStatus VerifierSocketClient::connect_nonblocking(int* out_fd) const noexcept {
    if (socket_path_.empty() || out_fd == nullptr) {
        return ApocryphaStatus::DAEMON_UNAVAILABLE;
    }

    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        last_error_ = ApocryphaError::make(ApocryphaStatus::ERR_SOCKET, errno, "socket(AF_UNIX) failed");
        return ApocryphaStatus::ERR_SOCKET;
    }
    SocketFdGuard guard(fd);

    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        last_error_ = ApocryphaError::make(ApocryphaStatus::ERR_SOCKET, errno, "fcntl(O_NONBLOCK) failed");
        return ApocryphaStatus::ERR_SOCKET;
    }

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (socket_path_.size() >= sizeof(addr.sun_path)) {
        return ApocryphaStatus::ERR_LIMIT_EXCEEDED;
    }
    std::memcpy(addr.sun_path, socket_path_.data(), socket_path_.size());
    addr.sun_path[socket_path_.size()] = '\0';

    const int rc = ::connect(fd, reinterpret_cast<const struct sockaddr*>(&addr), sizeof(addr));
    if (rc == 0) {
        *out_fd = guard.release();
        return ApocryphaStatus::OK;
    }

    if (errno == ENOENT || errno == ECONNREFUSED || errno == ENOTSOCK || errno == EACCES) {
        last_error_ = ApocryphaError::make(
            ApocryphaStatus::DAEMON_UNAVAILABLE,
            errno,
            "apocrypha-verifierd socket offline"
        );
        return ApocryphaStatus::DAEMON_UNAVAILABLE;
    }

    if (errno != EINPROGRESS) {
        last_error_ = ApocryphaError::make(ApocryphaStatus::ERR_SOCKET, errno, "connect() failed");
        return ApocryphaStatus::ERR_SOCKET;
    }

    struct pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLOUT;
    const int prc = ::poll(&pfd, 1, timeout_ms_);
    if (prc == 0) {
        last_error_ = ApocryphaError::make(ApocryphaStatus::ERR_TIMEOUT, 0, "connect poll timeout");
        return ApocryphaStatus::ERR_TIMEOUT;
    }
    if (prc < 0) {
        last_error_ = ApocryphaError::make(ApocryphaStatus::ERR_SOCKET, errno, "connect poll error");
        return ApocryphaStatus::ERR_SOCKET;
    }

    int so_err = 0;
    socklen_t so_len = sizeof(so_err);
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0 || so_err != 0) {
        last_error_ = ApocryphaError::make(ApocryphaStatus::DAEMON_UNAVAILABLE, so_err, "connect failed");
        return ApocryphaStatus::DAEMON_UNAVAILABLE;
    }

    *out_fd = guard.release();
    return ApocryphaStatus::OK;
}

ApocryphaStatus VerifierSocketClient::send_all_poll(int fd, const uint8_t* data, size_t size) const noexcept {
    size_t sent = 0U;
    while (sent < size) {
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        const int prc = ::poll(&pfd, 1, timeout_ms_);
        if (prc == 0) {
            return ApocryphaStatus::ERR_TIMEOUT;
        }
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return ApocryphaStatus::ERR_SOCKET;
        }

        const ssize_t n = ::send(fd, data + sent, size - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                continue;
            }
            return ApocryphaStatus::ERR_SOCKET;
        }
        if (n == 0) {
            return ApocryphaStatus::ERR_SOCKET;
        }
        sent += static_cast<size_t>(n);
    }
    return ApocryphaStatus::OK;
}

ApocryphaStatus VerifierSocketClient::recv_all_poll(int fd, uint8_t* data, size_t size) const noexcept {
    size_t received = 0U;
    while (received < size) {
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        const int prc = ::poll(&pfd, 1, timeout_ms_);
        if (prc == 0) {
            return ApocryphaStatus::ERR_TIMEOUT;
        }
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return ApocryphaStatus::ERR_SOCKET;
        }

        const ssize_t n = ::recv(fd, data + received, size - received, 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                continue;
            }
            return ApocryphaStatus::ERR_SOCKET;
        }
        if (n == 0) {
            return ApocryphaStatus::ERR_PROTOCOL;
        }
        received += static_cast<size_t>(n);
    }
    return ApocryphaStatus::OK;
}

ApocryphaStatus VerifierSocketClient::roundtrip(
    VerifierOpcode opcode,
    std::span<const uint8_t> request_payload,
    VerifierPacketHeader* out_response_header,
    std::span<uint8_t> out_response_payload,
    size_t* out_response_length
) const noexcept {
    if (out_response_header == nullptr) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }
    if (request_payload.size() > MAX_IPC_PAYLOAD_BYTES) {
        return ApocryphaStatus::ERR_LIMIT_EXCEEDED;
    }

    int fd = -1;
    ApocryphaStatus status = connect_nonblocking(&fd);
    if (status != ApocryphaStatus::OK) {
        return status;
    }
    SocketFdGuard guard(fd);

    VerifierPacketHeader req_hdr{};
    req_hdr.magic = IPC_MAGIC;
    req_hdr.version = FORMAT_VERSION;
    req_hdr.opcode = static_cast<uint16_t>(opcode);
    req_hdr.status = 0;
    req_hdr.payload_length = static_cast<uint32_t>(request_payload.size());

    status = send_all_poll(fd, reinterpret_cast<const uint8_t*>(&req_hdr), sizeof(req_hdr));
    if (status != ApocryphaStatus::OK) {
        last_error_ = ApocryphaError::make(status, errno, "send header failed");
        return status;
    }

    if (!request_payload.empty()) {
        status = send_all_poll(fd, request_payload.data(), request_payload.size());
        if (status != ApocryphaStatus::OK) {
            last_error_ = ApocryphaError::make(status, errno, "send payload failed");
            return status;
        }
    }

    status = recv_all_poll(fd, reinterpret_cast<uint8_t*>(out_response_header), sizeof(VerifierPacketHeader));
    if (status != ApocryphaStatus::OK) {
        last_error_ = ApocryphaError::make(status, errno, "recv response header failed");
        return status;
    }

    if (out_response_header->magic != IPC_MAGIC || out_response_header->version != FORMAT_VERSION) {
        last_error_ = ApocryphaError::make(ApocryphaStatus::ERR_PROTOCOL, 0, "invalid IPC response header");
        return ApocryphaStatus::ERR_PROTOCOL;
    }

    const size_t resp_len = static_cast<size_t>(out_response_header->payload_length);
    if (resp_len > MAX_IPC_PAYLOAD_BYTES) {
        last_error_ = ApocryphaError::make(ApocryphaStatus::ERR_PROTOCOL, 0, "response payload exceeds limit");
        return ApocryphaStatus::ERR_PROTOCOL;
    }

    if (resp_len > 0U) {
        if (resp_len > out_response_payload.size()) {
            // Drain into small stack buffer to leave socket clean before returning error
            return ApocryphaStatus::ERR_BUFFER_TOO_SMALL;
        }
        status = recv_all_poll(fd, out_response_payload.data(), resp_len);
        if (status != ApocryphaStatus::OK) {
            last_error_ = ApocryphaError::make(status, errno, "recv response payload failed");
            return status;
        }
    }

    if (out_response_length != nullptr) {
        *out_response_length = resp_len;
    }

    return static_cast<ApocryphaStatus>(out_response_header->status);
}

ApocryphaStatus VerifierSocketClient::ping() const noexcept {
    VerifierPacketHeader resp{};
    std::array<uint8_t, 32> buf{};
    size_t len = 0U;
    return roundtrip(VerifierOpcode::OP_PING, {}, &resp, buf, &len);
}

bool VerifierSocketClient::is_available() const noexcept {
    return ping() == ApocryphaStatus::OK;
}

ApocryphaStatus VerifierSocketClient::math_simplify(
    std::string_view expression,
    std::span<char> out_buffer,
    size_t* out_length
) noexcept {
    if (expression.empty() || out_buffer.empty()) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    const std::span<const uint8_t> req(reinterpret_cast<const uint8_t*>(expression.data()), expression.size());
    std::span<uint8_t> resp_buf(reinterpret_cast<uint8_t*>(out_buffer.data()), out_buffer.size() - 1U);
    VerifierPacketHeader resp_hdr{};
    size_t resp_len = 0U;

    const ApocryphaStatus st = roundtrip(VerifierOpcode::OP_MATH_SIMPLIFY, req, &resp_hdr, resp_buf, &resp_len);
    if (st != ApocryphaStatus::OK) {
        return st;
    }

    out_buffer[resp_len] = '\0';
    if (out_length != nullptr) {
        *out_length = resp_len;
    }
    return ApocryphaStatus::OK;
}

ApocryphaStatus VerifierSocketClient::math_verify(
    std::string_view lhs_expression,
    std::string_view rhs_expression,
    bool* out_equivalent
) noexcept {
    if (lhs_expression.empty() || rhs_expression.empty() || out_equivalent == nullptr) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    // Wire encoding: [uint32_t lhs_len][lhs_bytes][uint32_t rhs_len][rhs_bytes]
    std::vector<uint8_t> payload{};
    const uint32_t lhs_len = static_cast<uint32_t>(lhs_expression.size());
    const uint32_t rhs_len = static_cast<uint32_t>(rhs_expression.size());
    payload.resize(sizeof(uint32_t) * 2U + lhs_len + rhs_len);

    uint8_t* p = payload.data();
    std::memcpy(p, &lhs_len, sizeof(uint32_t));
    p += sizeof(uint32_t);
    std::memcpy(p, lhs_expression.data(), lhs_len);
    p += lhs_len;
    std::memcpy(p, &rhs_len, sizeof(uint32_t));
    p += sizeof(uint32_t);
    std::memcpy(p, rhs_expression.data(), rhs_len);

    VerifierPacketHeader resp_hdr{};
    std::array<uint8_t, 16> resp_buf{};
    size_t resp_len = 0U;
    const ApocryphaStatus st = roundtrip(VerifierOpcode::OP_MATH_VERIFY, payload, &resp_hdr, resp_buf, &resp_len);
    if (st != ApocryphaStatus::OK) {
        return st;
    }
    if (resp_len < 1U) {
        return ApocryphaStatus::ERR_PROTOCOL;
    }

    *out_equivalent = (resp_buf[0] != 0U);
    return ApocryphaStatus::OK;
}

ApocryphaStatus VerifierSocketClient::asm_disasm(
    AsmArch arch,
    uint64_t base_address,
    std::span<const uint8_t> code,
    uint32_t max_insns,
    std::span<char> out_buffer,
    size_t* out_length
) noexcept {
    if (code.empty() || out_buffer.empty()) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    AsmDisasmRequestHeader req_hdr{};
    req_hdr.arch = static_cast<uint8_t>(arch);
    req_hdr.max_insns = max_insns;
    req_hdr.base_address = base_address;
    req_hdr.code_length = static_cast<uint32_t>(code.size());

    std::vector<uint8_t> payload{};
    payload.resize(sizeof(req_hdr) + code.size());
    std::memcpy(payload.data(), &req_hdr, sizeof(req_hdr));
    std::memcpy(payload.data() + sizeof(req_hdr), code.data(), code.size());

    VerifierPacketHeader resp_hdr{};
    std::span<uint8_t> resp_buf(reinterpret_cast<uint8_t*>(out_buffer.data()), out_buffer.size() - 1U);
    size_t resp_len = 0U;

    const ApocryphaStatus st = roundtrip(VerifierOpcode::OP_ASM_DISASM, payload, &resp_hdr, resp_buf, &resp_len);
    if (st != ApocryphaStatus::OK) {
        return st;
    }

    out_buffer[resp_len] = '\0';
    if (out_length != nullptr) {
        *out_length = resp_len;
    }
    return ApocryphaStatus::OK;
}

ApocryphaStatus VerifierSocketClient::asm_emulate(
    const AsmEmulateRequestHeader& request,
    std::span<const uint8_t> code,
    AsmEmulateResponsePayload* out_result
) noexcept {
    if (code.empty() || out_result == nullptr) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    AsmEmulateRequestHeader capped = request;
    if (capped.max_insns == 0U || capped.max_insns > DEFAULT_MAX_EMULATION_INSNS) {
        capped.max_insns = DEFAULT_MAX_EMULATION_INSNS;
    }
    capped.code_length = static_cast<uint32_t>(code.size());

    std::vector<uint8_t> payload{};
    payload.resize(sizeof(capped) + code.size());
    std::memcpy(payload.data(), &capped, sizeof(capped));
    std::memcpy(payload.data() + sizeof(capped), code.data(), code.size());

    VerifierPacketHeader resp_hdr{};
    std::array<uint8_t, sizeof(AsmEmulateResponsePayload)> resp_buf{};
    size_t resp_len = 0U;

    const ApocryphaStatus st = roundtrip(VerifierOpcode::OP_ASM_EMULATE, payload, &resp_hdr, resp_buf, &resp_len);
    if (st != ApocryphaStatus::OK) {
        return st;
    }
    if (resp_len < sizeof(AsmEmulateResponsePayload)) {
        return ApocryphaStatus::ERR_PROTOCOL;
    }

    std::memcpy(out_result, resp_buf.data(), sizeof(AsmEmulateResponsePayload));
    return ApocryphaStatus::OK;
}

} // namespace apocrypha
