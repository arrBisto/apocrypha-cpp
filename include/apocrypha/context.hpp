#ifndef APOCRYPHA_CONTEXT_HPP
#define APOCRYPHA_CONTEXT_HPP

#include "apocrypha/blueprint.hpp"
#include "apocrypha/scanner.hpp"
#include "apocrypha/storage.hpp"
#include "apocrypha/types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace apocrypha {

struct ComposeOptions {
    uint32_t max_total_tokens = 8192U;
    uint32_t max_swap_frame_tokens = 2048U;
    uint32_t max_rolling_tail_tokens = 3072U;
    uint32_t rolling_tail_min_turns = 2U;
    uint32_t simhash_candidates = DEFAULT_TOP_K_SIMHASH;
    uint32_t swap_frame_max_hits = 8U;
    bool     include_slot_headers = true;
};

struct ComposedContext {
    std::string               buffer{};
    std::array<SlotSpan, 4>   slots{};
    std::vector<uint32_t>     paged_turn_indices{};
    std::vector<uint32_t>     tail_turn_indices{};
    size_t                    unchanged_prefix_bytes = 0U;
    uint32_t                  total_estimated_tokens = 0U;

    [[nodiscard]] std::string_view view() const noexcept { return buffer; }
    [[nodiscard]] std::string_view slot_view(SlotId id) const noexcept;
};

class SlotComposer {
public:
    SlotComposer() noexcept = default;
    ~SlotComposer() noexcept = default;

    // SLOT_1_KERNEL: immutable system prompt / kernel instructions
    void set_kernel_prompt(std::string_view kernel_prompt) noexcept;
    [[nodiscard]] std::string_view kernel_prompt() const noexcept { return kernel_prompt_; }

    void reset_prefix_cache() noexcept;
    [[nodiscard]] size_t last_unchanged_prefix_bytes() const noexcept { return last_unchanged_prefix_bytes_; }

    // Assembles SLOT_1_KERNEL, SLOT_2_BLUEPRINT, SLOT_3_SWAP_FRAME, and SLOT_4_ROLLING_TAIL
    // and computes exact unchanged_prefix_bytes against the previous composed buffer for KV-cache reuse.
    [[nodiscard]] ApocryphaStatus compose(
        const SparseMmapArena& arena,
        const BlueprintMachine& blueprint,
        const NeonSimhashScanner& scanner,
        std::string_view active_query,
        std::span<const float> active_query_embedding,
        const ComposeOptions& options,
        ComposedContext* out_context
    ) noexcept;

    [[nodiscard]] static size_t compute_common_prefix_bytes(
        std::string_view previous,
        std::string_view current
    ) noexcept;

private:
    static void format_role_tag(uint8_t role, std::string* out) noexcept;

    std::string kernel_prompt_{};
    std::string previous_buffer_{};
    size_t      last_unchanged_prefix_bytes_ = 0U;
};

} // namespace apocrypha

#endif // APOCRYPHA_CONTEXT_HPP
