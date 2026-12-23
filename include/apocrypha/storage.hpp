#ifndef APOCRYPHA_STORAGE_HPP
#define APOCRYPHA_STORAGE_HPP

#include "apocrypha/types.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace apocrypha {

struct ArenaConfig {
    std::string workspace_dir{};
    uint64_t    history_capacity_bytes = DEFAULT_HISTORY_ARENA_BYTES;
    uint64_t    blueprint_capacity_bytes = DEFAULT_BLUEPRINT_ARENA_BYTES;
    uint32_t    max_turns = DEFAULT_MAX_TURNS;
    uint32_t    embedding_dim = 0U; // 0 disables embedding sidecar allocation
};

struct TurnAppendRequest {
    TurnRole               role = TurnRole::USER;
    uint8_t                flags = TURN_FLAG_NONE;
    uint32_t               token_count = 0U;
    uint32_t               timestamp_sec = 0U;
    std::string_view       payload{};
    const SimHash256*      simhash = nullptr;      // Optional; auto-computed if null
    std::span<const float> embedding{};            // Optional dense vector
};

class SparseMmapArena {
public:
    SparseMmapArena() noexcept = default;
    ~SparseMmapArena() noexcept;

    SparseMmapArena(const SparseMmapArena&) = delete;
    SparseMmapArena& operator=(const SparseMmapArena&) = delete;

    SparseMmapArena(SparseMmapArena&& other) noexcept;
    SparseMmapArena& operator=(SparseMmapArena&& other) noexcept;

    [[nodiscard]] ApocryphaStatus open(const ArenaConfig& config) noexcept;
    void close() noexcept;

    [[nodiscard]] bool is_open() const noexcept { return is_open_; }
    [[nodiscard]] const std::string& workspace_dir() const noexcept { return workspace_dir_; }
    [[nodiscard]] uint32_t turn_count() const noexcept;
    [[nodiscard]] uint32_t max_turns() const noexcept;
    [[nodiscard]] uint32_t embedding_dim() const noexcept;
    [[nodiscard]] uint64_t history_used_bytes() const noexcept;
    [[nodiscard]] uint64_t history_capacity_bytes() const noexcept { return history_size_; }

    // Appends an immutable sealed turn record into history.mmap,
    // writes a packed 26-byte MessagePointer into history.idx,
    // writes the 256-bit SimHash into history.sim,
    // and optionally writes float32 embedding into history.emb.
    [[nodiscard]] ApocryphaStatus append_sealed_turn(
        const TurnAppendRequest& request,
        uint32_t* out_turn_index = nullptr,
        MessagePointer* out_pointer = nullptr
    ) noexcept;

    // Zero-copy read view directly into history.mmap (Aperture A: full UI visibility).
    [[nodiscard]] ApocryphaStatus get_turn_view(
        uint32_t turn_index,
        std::string_view* out_view
    ) const noexcept;

    // Zero-copy read view for Aperture B agent retrieval; returns ERR_NOT_FOUND
    // if the turn is marked TURN_FLAG_NOISE_QUARANTINED.
    [[nodiscard]] ApocryphaStatus get_turn_view_for_agent(
        uint32_t turn_index,
        std::string_view* out_view
    ) const noexcept;

    [[nodiscard]] bool is_turn_quarantined(uint32_t turn_index) const noexcept;

    [[nodiscard]] ApocryphaStatus get_pointer(
        uint32_t turn_index,
        MessagePointer* out_pointer
    ) const noexcept;

    [[nodiscard]] const MessagePointer* pointers_data() const noexcept;
    [[nodiscard]] std::span<const MessagePointer> pointers() const noexcept;

    [[nodiscard]] const SimHash256* get_simhash(uint32_t turn_index) const noexcept;
    [[nodiscard]] std::span<const SimHash256> simhashes() const noexcept;

    [[nodiscard]] std::span<const float> get_embedding(uint32_t turn_index) const noexcept;

    // Page 0 (blueprint.mmap) direct accessors
    [[nodiscard]] uint8_t* blueprint_data() noexcept { return blueprint_base_; }
    [[nodiscard]] const uint8_t* blueprint_data() const noexcept { return blueprint_base_; }
    [[nodiscard]] size_t blueprint_capacity() const noexcept { return static_cast<size_t>(blueprint_size_); }
    [[nodiscard]] size_t blueprint_used_bytes() const noexcept;
    [[nodiscard]] std::string_view blueprint_view() const noexcept;
    [[nodiscard]] ApocryphaStatus write_blueprint(std::string_view content) noexcept;

    // Flush dirty pages to backing storage
    [[nodiscard]] ApocryphaStatus sync_all(bool async = false) noexcept;

    [[nodiscard]] const ApocryphaError& last_error() const noexcept { return last_error_; }

private:
    void set_error(ApocryphaStatus code, int32_t err, std::string_view msg) noexcept;
    void move_from(SparseMmapArena&& other) noexcept;

    [[nodiscard]] ApocryphaStatus open_or_create_file(
        std::string_view path,
        uint64_t required_size,
        int* out_fd,
        uint8_t** out_base,
        bool* out_created
    ) noexcept;

    bool        is_open_ = false;
    std::string workspace_dir_{};

    int      history_fd_ = -1;
    uint8_t* history_base_ = nullptr;
    uint64_t history_size_ = 0U;

    int      index_fd_ = -1;
    uint8_t* index_base_ = nullptr;
    uint64_t index_size_ = 0U;

    int      simhash_fd_ = -1;
    uint8_t* simhash_base_ = nullptr;
    uint64_t simhash_size_ = 0U;

    int      embed_fd_ = -1;
    uint8_t* embed_base_ = nullptr;
    uint64_t embed_size_ = 0U;

    int      blueprint_fd_ = -1;
    uint8_t* blueprint_base_ = nullptr;
    uint64_t blueprint_size_ = 0U;

    ApocryphaError last_error_{};
};

} // namespace apocrypha

#endif // APOCRYPHA_STORAGE_HPP
