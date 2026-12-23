#ifndef APOCRYPHA_TYPES_HPP
#define APOCRYPHA_TYPES_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace apocrypha {

// ------------------------------------------------------------------------------
// Global Engine Constants
// ------------------------------------------------------------------------------
inline constexpr uint32_t APOCRYPHA_VERSION_MAJOR = 1U;
inline constexpr uint32_t APOCRYPHA_VERSION_MINOR = 0U;
inline constexpr uint32_t APOCRYPHA_VERSION_PATCH = 0U;

inline constexpr uint32_t HISTORY_MAGIC = 0x59525041U;   // "APRY"
inline constexpr uint32_t INDEX_MAGIC   = 0x58495041U;   // "APIX"
inline constexpr uint32_t SIMHASH_MAGIC = 0x48535041U;   // "APSH"
inline constexpr uint32_t EMBED_MAGIC   = 0x424D5041U;   // "APMB"
inline constexpr uint32_t IPC_MAGIC     = 0x43504941U;   // "AIPC"
inline constexpr uint16_t FORMAT_VERSION = 1U;

inline constexpr uint64_t DEFAULT_HISTORY_ARENA_BYTES   = 256ULL * 1024ULL * 1024ULL;
inline constexpr uint64_t DEFAULT_BLUEPRINT_ARENA_BYTES = 1ULL * 1024ULL * 1024ULL;
inline constexpr uint32_t DEFAULT_MAX_TURNS             = 262144U;
inline constexpr uint32_t DEFAULT_TOP_K_SIMHASH         = 64U;
inline constexpr uint32_t DEFAULT_MAX_EMULATION_INSNS   = 10000U;
inline constexpr int32_t  DEFAULT_IPC_TIMEOUT_MS        = 250;
inline constexpr uint32_t MAX_IPC_PAYLOAD_BYTES         = 1024U * 1024U;

inline constexpr size_t SIMHASH_BITS  = 256U;
inline constexpr size_t SIMHASH_BYTES = 32U;

inline constexpr std::string_view HISTORY_FILENAME   = "history.mmap";
inline constexpr std::string_view INDEX_FILENAME     = "history.idx";
inline constexpr std::string_view SIMHASH_FILENAME   = "history.sim";
inline constexpr std::string_view EMBEDDING_FILENAME = "history.emb";
inline constexpr std::string_view BLUEPRINT_FILENAME = "blueprint.mmap";
inline constexpr std::string_view VERIFIER_SOCK_NAME = "apocrypha_verifier.sock";

// ------------------------------------------------------------------------------
// Status & Error Types (No Exceptions / No RTTI)
// ------------------------------------------------------------------------------
enum class ApocryphaStatus : int32_t {
    OK                      = 0,
    ERR_INVALID_ARG         = -1,
    ERR_IO                  = -2,
    ERR_MMAP                = -3,
    ERR_OUT_OF_SPACE        = -4,
    ERR_CORRUPT_INDEX       = -5,
    ERR_NOT_FOUND           = -6,
    ERR_BUFFER_TOO_SMALL    = -7,
    ERR_SOCKET              = -8,
    ERR_DAEMON_OFFLINE      = -9,
    DAEMON_UNAVAILABLE      = -9,
    ERR_TIMEOUT             = -10,
    ERR_PROTOCOL            = -11,
    ERR_VERIFICATION_FAILED = -12,
    ERR_STATE_INVALID       = -13,
    ERR_LIMIT_EXCEEDED      = -14,
    ERR_NOT_SUPPORTED       = -15
};

[[nodiscard]] const char* status_to_string(ApocryphaStatus status) noexcept;

struct ApocryphaError {
    ApocryphaStatus code = ApocryphaStatus::OK;
    int32_t sys_errno = 0;
    std::array<char, 128> message{};

    static ApocryphaError make(ApocryphaStatus c, int32_t err, std::string_view msg) noexcept;
};

// ------------------------------------------------------------------------------
// Turn Storage Metadata (Packed 26-byte MessagePointer)
// ------------------------------------------------------------------------------
enum class TurnRole : uint8_t {
    SYSTEM    = 0U,
    USER      = 1U,
    ASSISTANT = 2U,
    TOOL      = 3U,
    SUMMARY   = 4U
};

enum TurnFlags : uint8_t {
    TURN_FLAG_NONE          = 0x00U,
    TURN_FLAG_HAS_EMBEDDING = 0x01U,
    TURN_FLAG_PINNED        = 0x02U,
    TURN_FLAG_VERIFIED          = 0x04U,
    TURN_FLAG_GOTCHA            = 0x08U,
    TURN_FLAG_NOISE_QUARANTINED = 0x10U
};

#pragma pack(push, 1)
struct MessagePointer {
    uint64_t byte_offset;    // Offset to raw UTF-8 payload in history.mmap
    uint32_t byte_length;    // Length of raw UTF-8 payload in bytes
    uint32_t turn_id;        // Monotonic turn identifier
    uint32_t token_count;    // Exact or estimated token count
    uint32_t timestamp_sec;  // UNIX epoch seconds
    uint8_t  role;           // TurnRole encoded as uint8_t
    uint8_t  flags;          // TurnFlags bitmask
};
#pragma pack(pop)

static_assert(sizeof(MessagePointer) == 26, "MessagePointer must be exactly 26 bytes packed");

struct alignas(32) SimHash256 {
    std::array<uint8_t, SIMHASH_BYTES> bytes{};
};

static_assert(sizeof(SimHash256) == 32, "SimHash256 must be 32 bytes");

#pragma pack(push, 1)
struct TurnRecordHeader {
    uint32_t magic;          // HISTORY_MAGIC
    uint16_t version;        // FORMAT_VERSION
    uint8_t  role;           // TurnRole
    uint8_t  flags;          // TurnFlags
    uint32_t turn_id;
    uint32_t timestamp_sec;
    uint32_t token_count;
    uint32_t payload_length;
    uint32_t payload_crc32;
    uint32_t reserved;
};

struct IndexFileHeader {
    uint32_t magic;          // INDEX_MAGIC
    uint16_t version;        // FORMAT_VERSION
    uint16_t entry_size;     // sizeof(MessagePointer) == 26
    uint32_t turn_count;
    uint32_t max_turns;
    uint64_t history_cursor; // Next free byte offset in history.mmap
    uint64_t history_size;   // Total mapped size of history.mmap
};

struct SimhashFileHeader {
    uint32_t magic;          // SIMHASH_MAGIC
    uint16_t version;        // FORMAT_VERSION
    uint16_t entry_size;     // sizeof(SimHash256) == 32
    uint32_t turn_count;
    uint32_t max_turns;
    uint8_t  reserved[16];   // Keeps data array 32-byte aligned
};

struct EmbeddingFileHeader {
    uint32_t magic;          // EMBED_MAGIC
    uint16_t version;        // FORMAT_VERSION
    uint16_t reserved;
    uint32_t embedding_dim;
    uint32_t turn_count;
    uint32_t max_turns;
    uint32_t reserved2;
    uint64_t data_cursor;    // Float element offset in data region
};
#pragma pack(pop)

static_assert(sizeof(SimhashFileHeader) == 32, "SimhashFileHeader must be 32 bytes for alignment");

// ------------------------------------------------------------------------------
// Page 0 Blueprint State Machine Types
// ------------------------------------------------------------------------------
enum class TaskState : uint8_t {
    PENDING       = 0U, // [ ]
    ACTIVE        = 1U, // [~]
    DONE          = 2U, // [x]
    VERIFIED_DONE = 3U  // [V]
};

enum class DeltaOp : uint8_t {
    ADD_SPEC           = 0U,
    UPDATE_SPEC        = 1U,
    SET_STATE          = 2U,
    ADD_GOTCHA         = 3U,
    COLLAPSE_MILESTONE = 4U
};

struct BlueprintDelta {
    DeltaOp          op = DeltaOp::ADD_SPEC;
    std::string_view id{};
    std::string_view title{};
    std::string_view detail{};
    TaskState        state = TaskState::PENDING;
};

struct BlueprintEvent {
    DeltaOp          op = DeltaOp::ADD_SPEC;
    std::string_view target_id{};
    TaskState        new_state = TaskState::PENDING;
    std::string_view message{};
    uint64_t         revision = 0U;
};

using BlueprintObserverFn = void (*)(const BlueprintEvent* event, void* user_data);

// ------------------------------------------------------------------------------
// Aperture B Slot Types
// ------------------------------------------------------------------------------
enum class SlotId : uint8_t {
    SLOT_1_KERNEL       = 0U,
    SLOT_2_BLUEPRINT    = 1U,
    SLOT_3_SWAP_FRAME   = 2U,
    SLOT_4_ROLLING_TAIL = 3U
};

struct SlotSpan {
    SlotId   slot = SlotId::SLOT_1_KERNEL;
    size_t   offset = 0U;
    size_t   length = 0U;
    uint32_t estimated_tokens = 0U;
};

// ------------------------------------------------------------------------------
// Verifier IPC Protocol Types (AF_UNIX Binary Framing)
// ------------------------------------------------------------------------------
enum class VerifierOpcode : uint16_t {
    OP_PING          = 1U,
    OP_MATH_SIMPLIFY = 2U,
    OP_MATH_VERIFY   = 3U,
    OP_ASM_DISASM    = 4U,
    OP_ASM_EMULATE   = 5U
};

enum class AsmArch : uint8_t {
    ARM64  = 0U,
    X86_64 = 1U
};

#pragma pack(push, 1)
struct VerifierPacketHeader {
    uint32_t magic;          // IPC_MAGIC
    uint16_t version;        // FORMAT_VERSION
    uint16_t opcode;         // VerifierOpcode
    int32_t  status;         // ApocryphaStatus (0 on request)
    uint32_t payload_length; // Bytes immediately following header
};

struct AsmDisasmRequestHeader {
    uint8_t  arch;           // AsmArch
    uint8_t  reserved[3];
    uint32_t max_insns;      // 0 = decode all in buffer
    uint64_t base_address;
    uint32_t code_length;
};

struct AsmEmulateRequestHeader {
    uint8_t  arch;           // AsmArch
    uint8_t  reserved[3];
    uint32_t max_insns;      // Capped strictly at DEFAULT_MAX_EMULATION_INSNS
    uint64_t base_address;
    uint64_t stack_address;
    uint64_t initial_reg0;   // ARM64: X0, x86_64: RDI
    uint64_t initial_reg1;   // ARM64: X1, x86_64: RSI
    uint32_t code_length;
};

struct AsmEmulateResponsePayload {
    uint64_t final_pc;
    uint64_t return_value;   // ARM64: X0, x86_64: RAX
    uint64_t reg1_value;     // ARM64: X1, x86_64: RBX
    uint32_t insns_executed;
    uint32_t uc_error_code;
};
#pragma pack(pop)

static_assert(sizeof(VerifierPacketHeader) == 16, "VerifierPacketHeader must be 16 bytes");

// ------------------------------------------------------------------------------
// Host Harness Extension Interfaces (Concrete Virtual Interfaces, No Templates)
// ------------------------------------------------------------------------------
class IEmbedder {
public:
    virtual ~IEmbedder() = default;
    [[nodiscard]] virtual uint32_t dimension() const noexcept = 0;
    [[nodiscard]] virtual ApocryphaStatus embed_text(
        std::string_view text,
        std::span<float> out_vector
    ) = 0;
};

class IVerifier {
public:
    virtual ~IVerifier() = default;
    [[nodiscard]] virtual bool is_available() const noexcept = 0;
    [[nodiscard]] virtual ApocryphaStatus math_simplify(
        std::string_view expression,
        std::span<char> out_buffer,
        size_t* out_length
    ) = 0;
    [[nodiscard]] virtual ApocryphaStatus math_verify(
        std::string_view lhs_expression,
        std::string_view rhs_expression,
        bool* out_equivalent
    ) = 0;
    [[nodiscard]] virtual ApocryphaStatus asm_disasm(
        AsmArch arch,
        uint64_t base_address,
        std::span<const uint8_t> code,
        uint32_t max_insns,
        std::span<char> out_buffer,
        size_t* out_length
    ) = 0;
    [[nodiscard]] virtual ApocryphaStatus asm_emulate(
        const AsmEmulateRequestHeader& request,
        std::span<const uint8_t> code,
        AsmEmulateResponsePayload* out_result
    ) = 0;
};

class IPatcher {
public:
    virtual ~IPatcher() = default;
    [[nodiscard]] virtual ApocryphaStatus apply_patch(
        const BlueprintDelta& delta
    ) = 0;
};

// Simple concrete helper for token estimation (~4 chars/token)
[[nodiscard]] uint32_t estimate_token_count(std::string_view text) noexcept;

} // namespace apocrypha

#endif // APOCRYPHA_TYPES_HPP
