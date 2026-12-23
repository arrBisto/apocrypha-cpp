#include "apocrypha/context.hpp"

#include <algorithm>
#include <unordered_set>

namespace apocrypha {

std::string_view ComposedContext::slot_view(SlotId id) const noexcept {
    const size_t idx = static_cast<size_t>(id);
    if (idx >= slots.size()) {
        return {};
    }
    const SlotSpan& s = slots[idx];
    if (s.offset > buffer.size() || s.length > (buffer.size() - s.offset)) {
        return {};
    }
    return std::string_view(buffer.data() + s.offset, s.length);
}

void SlotComposer::set_kernel_prompt(std::string_view kernel_prompt) noexcept {
    kernel_prompt_ = std::string(kernel_prompt);
}

void SlotComposer::reset_prefix_cache() noexcept {
    previous_buffer_.clear();
    last_unchanged_prefix_bytes_ = 0U;
}

size_t SlotComposer::compute_common_prefix_bytes(
    std::string_view previous,
    std::string_view current
) noexcept {
    const size_t limit = std::min(previous.size(), current.size());
    size_t i = 0U;
    while (i < limit && previous[i] == current[i]) {
        ++i;
    }
    return i;
}

void SlotComposer::format_role_tag(uint8_t role, std::string* out) noexcept {
    switch (static_cast<TurnRole>(role)) {
        case TurnRole::SYSTEM:    out->append("[SYSTEM] "); break;
        case TurnRole::USER:      out->append("[USER] "); break;
        case TurnRole::ASSISTANT: out->append("[ASSISTANT] "); break;
        case TurnRole::TOOL:      out->append("[TOOL] "); break;
        case TurnRole::SUMMARY:   out->append("[SUMMARY] "); break;
    }
}

ApocryphaStatus SlotComposer::compose(
    const SparseMmapArena& arena,
    const BlueprintMachine& blueprint,
    const NeonSimhashScanner& scanner,
    std::string_view active_query,
    std::span<const float> active_query_embedding,
    const ComposeOptions& options,
    ComposedContext* out_context
) noexcept {
    if (out_context == nullptr) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    out_context->buffer.clear();
    out_context->paged_turn_indices.clear();
    out_context->tail_turn_indices.clear();
    out_context->unchanged_prefix_bytes = 0U;
    out_context->total_estimated_tokens = 0U;

    for (size_t i = 0U; i < 4U; ++i) {
        out_context->slots[i] = SlotSpan{static_cast<SlotId>(i), 0U, 0U, 0U};
    }

    std::string& buf = out_context->buffer;
    buf.reserve(static_cast<size_t>(options.max_total_tokens) * 4U + 512U);

    uint32_t remaining_tokens = options.max_total_tokens;

    // ------------------------------------------------------------------
    // SLOT 1: Immutable Kernel Prompt
    // ------------------------------------------------------------------
    {
        const size_t start = buf.size();
        if (options.include_slot_headers) {
            buf.append("<<<SLOT_1_KERNEL>>>\n");
        }
        buf.append(kernel_prompt_);
        if (!kernel_prompt_.empty() && kernel_prompt_.back() != '\n') {
            buf.push_back('\n');
        }
        const size_t len = buf.size() - start;
        const uint32_t tok = estimate_token_count(std::string_view(buf.data() + start, len));
        out_context->slots[0] = SlotSpan{SlotId::SLOT_1_KERNEL, start, len, tok};
        remaining_tokens = (tok < remaining_tokens) ? (remaining_tokens - tok) : 0U;
    }

    // ------------------------------------------------------------------
    // SLOT 2: Live Page 0 Blueprint
    // ------------------------------------------------------------------
    {
        const size_t start = buf.size();
        std::string page0{};
        const ApocryphaStatus render_st = blueprint.render_page0(&page0);
        if (render_st != ApocryphaStatus::OK) {
            return render_st;
        }
        if (options.include_slot_headers) {
            buf.append("<<<SLOT_2_BLUEPRINT>>>\n");
        }
        if (remaining_tokens > 0U) {
            buf.append(page0);
            if (!page0.empty() && page0.back() != '\n') {
                buf.push_back('\n');
            }
        }
        const size_t len = buf.size() - start;
        const uint32_t tok = estimate_token_count(std::string_view(buf.data() + start, len));
        out_context->slots[1] = SlotSpan{SlotId::SLOT_2_BLUEPRINT, start, len, tok};
        remaining_tokens = (tok < remaining_tokens) ? (remaining_tokens - tok) : 0U;
    }

    // Pre-select SLOT 4 rolling tail turn indices so SLOT 3 does not duplicate them
    const uint32_t total_turns = arena.turn_count();
    const uint32_t tail_budget = std::min(options.max_rolling_tail_tokens, remaining_tokens);
    uint32_t tail_used_tokens = 0U;

    std::vector<uint32_t> tail_indices_rev{};
    if (total_turns > 0U && tail_budget > 0U) {
        for (uint32_t i = total_turns; i > 0U; --i) {
            const uint32_t idx = i - 1U;
            MessagePointer ptr{};
            if (arena.get_pointer(idx, &ptr) != ApocryphaStatus::OK) {
                continue;
            }
            if ((ptr.flags & TURN_FLAG_NOISE_QUARANTINED) != 0U) {
                continue;
            }
            const uint32_t est = ptr.token_count > 0U ? ptr.token_count : 1U;
            const bool below_min = tail_indices_rev.size() < static_cast<size_t>(options.rolling_tail_min_turns);
            if (!below_min && (tail_used_tokens + est) > tail_budget) {
                break;
            }
            tail_indices_rev.push_back(idx);
            tail_used_tokens += est;
            if (tail_used_tokens >= tail_budget && !below_min) {
                break;
            }
        }
    }
    std::reverse(tail_indices_rev.begin(), tail_indices_rev.end());

    std::unordered_set<uint32_t> tail_set{};
    tail_set.reserve(tail_indices_rev.size() * 2U + 1U);
    for (const uint32_t idx : tail_indices_rev) {
        tail_set.insert(idx);
    }

    // ------------------------------------------------------------------
    // SLOT 3: Swap Frame (Active Gotcha Tripwires + Paged Historical Turns)
    // ------------------------------------------------------------------
    {
        const size_t start = buf.size();
        const uint32_t avail_after_tail = (tail_used_tokens < remaining_tokens)
            ? (remaining_tokens - tail_used_tokens)
            : 0U;
        const uint32_t swap_budget = std::min(options.max_swap_frame_tokens, avail_after_tail);
        uint32_t swap_used = 0U;

        if (options.include_slot_headers) {
            buf.append("<<<SLOT_3_SWAP_FRAME>>>\n");
        }

        // Surface active Gotcha warnings directly inside Swap Frame
        for (const GotchaEntry& g : blueprint.gotchas()) {
            if (!g.active) {
                continue;
            }
            std::string line = "\xE2\x9A\xA0\xEF\xB8\x8F ACTIVE GOTCHA [";
            line.append(g.id);
            line.append("]: ");
            line.append(g.message);
            line.push_back('\n');
            const uint32_t line_tok = estimate_token_count(line);
            if (swap_used + line_tok <= swap_budget || swap_budget == 0U) {
                buf.append(line);
                swap_used += line_tok;
            }
        }

        // Spec-aware SimHash + cosine retrieval from older turns
        if (!active_query.empty() && total_turns > 0U && swap_used < swap_budget &&
            options.swap_frame_max_hits > 0U) {
            SimHash256 query_hash{};
            if (NeonSimhashScanner::compute_simhash(active_query, &query_hash) == ApocryphaStatus::OK) {
                std::vector<ScanCandidate> candidates{};
                const uint32_t cand_k = options.simhash_candidates > 0U
                    ? options.simhash_candidates
                    : DEFAULT_TOP_K_SIMHASH;
                if (scanner.scan_simhash_neon(arena.simhashes(), query_hash, cand_k, &candidates) ==
                    ApocryphaStatus::OK) {
                    std::vector<std::string_view> active_spec_ids{};
                    active_spec_ids.reserve(blueprint.specs().size());
                    for (const SpecEntry& s : blueprint.specs()) {
                        active_spec_ids.push_back(s.id);
                    }

                    std::vector<RankedResult> ranked{};
                    const uint32_t rank_k = options.swap_frame_max_hits + static_cast<uint32_t>(tail_indices_rev.size());
                    if (scanner.rank_candidates_neon(
                            arena,
                            active_query_embedding,
                            candidates,
                            active_spec_ids,
                            rank_k,
                            &ranked
                        ) == ApocryphaStatus::OK) {
                        for (const RankedResult& hit : ranked) {
                            if (out_context->paged_turn_indices.size() >= static_cast<size_t>(options.swap_frame_max_hits)) {
                                break;
                            }
                            if (tail_set.find(hit.turn_index) != tail_set.end()) {
                                continue;
                            }

                            MessagePointer ptr{};
                            std::string_view view{};
                            if (arena.get_pointer(hit.turn_index, &ptr) != ApocryphaStatus::OK ||
                                arena.get_turn_view_for_agent(hit.turn_index, &view) != ApocryphaStatus::OK) {
                                continue;
                            }

                            std::string entry{};
                            entry.append("[PAGE #");
                            entry.append(std::to_string(hit.turn_index));
                            entry.append("] ");
                            format_role_tag(ptr.role, &entry);
                            entry.append(view.data(), view.size());
                            entry.push_back('\n');

                            const uint32_t entry_tok = estimate_token_count(entry);
                            if (swap_used + entry_tok > swap_budget) {
                                continue;
                            }
                            buf.append(entry);
                            swap_used += entry_tok;
                            out_context->paged_turn_indices.push_back(hit.turn_index);
                        }
                    }
                }
            }
        }

        const size_t len = buf.size() - start;
        const uint32_t tok = estimate_token_count(std::string_view(buf.data() + start, len));
        out_context->slots[2] = SlotSpan{SlotId::SLOT_3_SWAP_FRAME, start, len, tok};
        remaining_tokens = (tok < remaining_tokens) ? (remaining_tokens - tok) : 0U;
    }

    // ------------------------------------------------------------------
    // SLOT 4: Rolling Active Tail
    // ------------------------------------------------------------------
    {
        const size_t start = buf.size();
        if (options.include_slot_headers) {
            buf.append("<<<SLOT_4_ROLLING_TAIL>>>\n");
        }

        for (const uint32_t idx : tail_indices_rev) {
            MessagePointer ptr{};
            std::string_view view{};
            if (arena.get_pointer(idx, &ptr) != ApocryphaStatus::OK ||
                arena.get_turn_view_for_agent(idx, &view) != ApocryphaStatus::OK) {
                continue;
            }
            format_role_tag(ptr.role, &buf);
            buf.append(view.data(), view.size());
            buf.push_back('\n');
            out_context->tail_turn_indices.push_back(idx);
        }

        const size_t len = buf.size() - start;
        const uint32_t tok = estimate_token_count(std::string_view(buf.data() + start, len));
        out_context->slots[3] = SlotSpan{SlotId::SLOT_4_ROLLING_TAIL, start, len, tok};
    }

    out_context->total_estimated_tokens = estimate_token_count(buf);
    out_context->unchanged_prefix_bytes = compute_common_prefix_bytes(previous_buffer_, buf);

    previous_buffer_ = buf;
    last_unchanged_prefix_bytes_ = out_context->unchanged_prefix_bytes;

    return ApocryphaStatus::OK;
}

} // namespace apocrypha
