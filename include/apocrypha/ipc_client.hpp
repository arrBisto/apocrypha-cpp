#ifndef APOCRYPHA_IPC_CLIENT_HPP
#define APOCRYPHA_IPC_CLIENT_HPP

#include "apocrypha/types.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace apocrypha {

class VerifierSocketClient : public IVerifier {
public:
    VerifierSocketClient() noexcept = default;
    ~VerifierSocketClient() noexcept override;

    VerifierSocketClient(const VerifierSocketClient&) = delete;
    VerifierSocketClient& operator=(const VerifierSocketClient&) = delete;

    VerifierSocketClient(VerifierSocketClient&& other) noexcept;
    VerifierSocketClient& operator=(VerifierSocketClient&& other) noexcept;

    // Configures socket path as <workspace_dir>/apocrypha_verifier.sock
    [[nodiscard]] ApocryphaStatus configure_workspace(
        std::string_view workspace_dir,
        int32_t timeout_ms = DEFAULT_IPC_TIMEOUT_MS
    ) noexcept;

    // Configures an explicit Unix domain socket path
    [[nodiscard]] ApocryphaStatus configure_socket_path(
        std::string_view socket_path,
        int32_t timeout_ms = DEFAULT_IPC_TIMEOUT_MS
    ) noexcept;

    void set_timeout_ms(int32_t timeout_ms) noexcept;
    [[nodiscard]] int32_t timeout_ms() const noexcept { return timeout_ms_; }
    [[nodiscard]] const std::string& socket_path() const noexcept { return socket_path_; }

    // Checks whether the daemon socket exists and accepts a ping within timeout_ms_
    [[nodiscard]] bool is_available() const noexcept override;
    [[nodiscard]] ApocryphaStatus ping() const noexcept;

    // IVerifier RPC calls (non-blocking AF_UNIX + poll() timeouts; graceful offline degradation)
    [[nodiscard]] ApocryphaStatus math_simplify(
        std::string_view expression,
        std::span<char> out_buffer,
        size_t* out_length
    ) noexcept override;

    [[nodiscard]] ApocryphaStatus math_verify(
        std::string_view lhs_expression,
        std::string_view rhs_expression,
        bool* out_equivalent
    ) noexcept override;

    [[nodiscard]] ApocryphaStatus asm_disasm(
        AsmArch arch,
        uint64_t base_address,
        std::span<const uint8_t> code,
        uint32_t max_insns,
        std::span<char> out_buffer,
        size_t* out_length
    ) noexcept override;

    [[nodiscard]] ApocryphaStatus asm_emulate(
        const AsmEmulateRequestHeader& request,
        std::span<const uint8_t> code,
        AsmEmulateResponsePayload* out_result
    ) noexcept override;

    [[nodiscard]] const ApocryphaError& last_error() const noexcept { return last_error_; }

private:
    [[nodiscard]] ApocryphaStatus connect_nonblocking(int* out_fd) const noexcept;
    [[nodiscard]] ApocryphaStatus send_all_poll(int fd, const uint8_t* data, size_t size) const noexcept;
    [[nodiscard]] ApocryphaStatus recv_all_poll(int fd, uint8_t* data, size_t size) const noexcept;

    [[nodiscard]] ApocryphaStatus roundtrip(
        VerifierOpcode opcode,
        std::span<const uint8_t> request_payload,
        VerifierPacketHeader* out_response_header,
        std::span<uint8_t> out_response_payload,
        size_t* out_response_length
    ) const noexcept;

    void set_error(ApocryphaStatus code, int32_t err, std::string_view msg) noexcept;

    std::string            socket_path_{};
    int32_t                timeout_ms_ = DEFAULT_IPC_TIMEOUT_MS;
    mutable ApocryphaError last_error_{};
};

} // namespace apocrypha

#endif // APOCRYPHA_IPC_CLIENT_HPP
