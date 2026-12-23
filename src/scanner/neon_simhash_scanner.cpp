#include "apocrypha/scanner.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cctype>
#include <cstring>

#if defined(__ARM_NEON)
    #include <arm_neon.h>
#endif

namespace apocrypha {

namespace {

// Deterministic 64-bit FNV-1a mixer for token-level SimHash projections
uint64_t splitmix64(uint64_t x) noexcept {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27U)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31U);
}

uint64_t fnv1a_token_hash(std::string_view token) noexcept {
    uint64_t h = 14695981039346656037ULL;
    for (const char raw : token) {
        const unsigned char c = static_cast<unsigned char>(raw);
        const uint8_t lower = (c >= 'A' && c <= 'Z') ? static_cast<uint8_t>(c + 32U) : static_cast<uint8_t>(c);
        h ^= static_cast<uint64_t>(lower);
        h *= 1099511628211ULL;
    }
    return h;
}

void accumulate_token_simhash(std::string_view token, int32_t weight, std::array<int32_t, SIMHASH_BITS>* accum) noexcept {
    const uint64_t base = fnv1a_token_hash(token);
    const std::array<uint64_t, 4> lanes = {
        splitmix64(base ^ 0xA0761D6478BD642FULL),
        splitmix64(base ^ 0xE7037ED1A0B428DBULL),
        splitmix64(base ^ 0x8EBC6AF09C88C6E3ULL),
        splitmix64(base ^ 0x589965CC75374CC3ULL)
    };

    for (size_t lane = 0U; lane < 4U; ++lane) {
        uint64_t bits = lanes[lane];
        const size_t bit_offset = lane * 64U;
        for (size_t b = 0U; b < 64U; ++b) {
            if ((bits & 1ULL) != 0ULL) {
                (*accum)[bit_offset + b] += weight;
            } else {
                (*accum)[bit_offset + b] -= weight;
            }
            bits >>= 1U;
        }
    }
}

bool is_token_char(char ch) noexcept {
    const unsigned char c = static_cast<unsigned char>(ch);
    return std::isalnum(c) != 0 || ch == '_' || ch == '-';
}

bool candidate_less(const ScanCandidate& a, const ScanCandidate& b) noexcept {
    if (a.hamming_distance != b.hamming_distance) {
        return a.hamming_distance < b.hamming_distance;
    }
    return a.turn_index < b.turn_index;
}

bool ranked_greater(const RankedResult& a, const RankedResult& b) noexcept {
    if (a.cosine_score != b.cosine_score) {
        return a.cosine_score > b.cosine_score;
    }
    if (a.hamming_distance != b.hamming_distance) {
        return a.hamming_distance < b.hamming_distance;
    }
    return a.turn_index < b.turn_index;
}

} // namespace

bool NeonSimhashScanner::using_neon_backend() noexcept {
#if defined(__ARM_NEON)
    return true;
#else
    return false;
#endif
}

ApocryphaStatus NeonSimhashScanner::compute_simhash(
    std::string_view text,
    SimHash256* out_hash
) noexcept {
    if (out_hash == nullptr) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    out_hash->bytes.fill(0U);
    if (text.empty()) {
        return ApocryphaStatus::OK;
    }

    std::array<int32_t, SIMHASH_BITS> accum{};
    accum.fill(0);

    std::string_view prev_token{};
    size_t i = 0U;
    size_t token_count = 0U;

    while (i < text.size()) {
        while (i < text.size() && !is_token_char(text[i])) {
            ++i;
        }
        const size_t start = i;
        while (i < text.size() && is_token_char(text[i])) {
            ++i;
        }
        if (i > start) {
            const std::string_view tok = text.substr(start, i - start);
            // Slight boost for uppercase spec/task identifiers (e.g., SPEC-01, T-04)
            const int32_t w = (tok.find("SPEC-") != std::string_view::npos || tok.find("T-") == 0U) ? 4 : 2;
            accumulate_token_simhash(tok, w, &accum);

            // Bigram feature for sharper phrase locality
            if (!prev_token.empty()) {
                const uint64_t bi = splitmix64(fnv1a_token_hash(prev_token) ^ (fnv1a_token_hash(tok) * 1315423911ULL));
                const std::array<uint64_t, 4> lanes = {
                    bi,
                    splitmix64(bi ^ 0x1D8E4E27C47D124FULL),
                    splitmix64(bi ^ 0x93D765DD8F9A6B13ULL),
                    splitmix64(bi ^ 0xC6BC279692B5CC83ULL)
                };
                for (size_t lane = 0U; lane < 4U; ++lane) {
                    uint64_t bits = lanes[lane];
                    const size_t offset = lane * 64U;
                    for (size_t b = 0U; b < 64U; ++b) {
                        accum[offset + b] += ((bits & 1ULL) != 0ULL) ? 1 : -1;
                        bits >>= 1U;
                    }
                }
            }
            prev_token = tok;
            ++token_count;
        }
    }

    if (token_count == 0U) {
        accumulate_token_simhash(text, 1, &accum);
    }

    for (size_t bit = 0U; bit < SIMHASH_BITS; ++bit) {
        if (accum[bit] > 0) {
            const size_t byte_idx = bit >> 3U;
            const uint8_t bit_mask = static_cast<uint8_t>(1U << (bit & 7U));
            out_hash->bytes[byte_idx] = static_cast<uint8_t>(out_hash->bytes[byte_idx] | bit_mask);
        }
    }

    return ApocryphaStatus::OK;
}

uint32_t NeonSimhashScanner::hamming_distance_neon(
    const SimHash256& a,
    const SimHash256& b
) noexcept {
#if defined(__ARM_NEON)
    const uint8x16_t a0 = vld1q_u8(a.bytes.data());
    const uint8x16_t b0 = vld1q_u8(b.bytes.data());
    const uint8x16_t a1 = vld1q_u8(a.bytes.data() + 16U);
    const uint8x16_t b1 = vld1q_u8(b.bytes.data() + 16U);

    const uint8x16_t x0 = veorq_u8(a0, b0);
    const uint8x16_t x1 = veorq_u8(a1, b1);

    const uint8x16_t c0 = vcntq_u8(x0);
    const uint8x16_t c1 = vcntq_u8(x1);

    return static_cast<uint32_t>(vaddlvq_u8(c0)) + static_cast<uint32_t>(vaddlvq_u8(c1));
#else
    uint64_t wa[4]{};
    uint64_t wb[4]{};
    std::memcpy(wa, a.bytes.data(), SIMHASH_BYTES);
    std::memcpy(wb, b.bytes.data(), SIMHASH_BYTES);

    uint32_t dist = 0U;
    dist += static_cast<uint32_t>(__builtin_popcountll(wa[0] ^ wb[0]));
    dist += static_cast<uint32_t>(__builtin_popcountll(wa[1] ^ wb[1]));
    dist += static_cast<uint32_t>(__builtin_popcountll(wa[2] ^ wb[2]));
    dist += static_cast<uint32_t>(__builtin_popcountll(wa[3] ^ wb[3]));
    return dist;
#endif
}

ApocryphaStatus NeonSimhashScanner::scan_simhash_neon(
    std::span<const SimHash256> corpus,
    const SimHash256& query,
    uint32_t top_k,
    std::vector<ScanCandidate>* out_candidates
) const noexcept {
    if (out_candidates == nullptr) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    out_candidates->clear();
    if (corpus.empty() || top_k == 0U) {
        return ApocryphaStatus::OK;
    }

    const size_t keep_k = std::min<size_t>(corpus.size(), static_cast<size_t>(top_k));
    out_candidates->reserve(keep_k);

    uint32_t worst_dist = SIMHASH_BITS + 1U;

#if defined(__ARM_NEON)
    const uint8x16_t q0 = vld1q_u8(query.bytes.data());
    const uint8x16_t q1 = vld1q_u8(query.bytes.data() + 16U);
#endif

    for (uint32_t idx = 0U; idx < static_cast<uint32_t>(corpus.size()); ++idx) {
        const SimHash256& item = corpus[idx];
#if defined(__ARM_NEON)
        const uint8x16_t i0 = vld1q_u8(item.bytes.data());
        const uint8x16_t i1 = vld1q_u8(item.bytes.data() + 16U);
        const uint32_t dist = static_cast<uint32_t>(vaddlvq_u8(vcntq_u8(veorq_u8(i0, q0)))) +
                              static_cast<uint32_t>(vaddlvq_u8(vcntq_u8(veorq_u8(i1, q1))));
#else
        const uint32_t dist = hamming_distance_neon(item, query);
#endif

        if (out_candidates->size() < keep_k) {
            out_candidates->push_back(ScanCandidate{idx, dist});
            std::push_heap(out_candidates->begin(), out_candidates->end(), candidate_less);
            worst_dist = out_candidates->front().hamming_distance;
        } else if (dist < worst_dist) {
            std::pop_heap(out_candidates->begin(), out_candidates->end(), candidate_less);
            out_candidates->back() = ScanCandidate{idx, dist};
            std::push_heap(out_candidates->begin(), out_candidates->end(), candidate_less);
            worst_dist = out_candidates->front().hamming_distance;
        }
    }

    std::sort(out_candidates->begin(), out_candidates->end(), candidate_less);
    return ApocryphaStatus::OK;
}

float NeonSimhashScanner::cosine_similarity_neon(
    std::span<const float> a,
    std::span<const float> b
) noexcept {
    if (a.empty() || a.size() != b.size()) {
        return 0.0f;
    }

    const size_t n = a.size();
    float dot = 0.0f;
    float norm_a = 0.0f;
    float norm_b = 0.0f;
    size_t i = 0U;

#if defined(__ARM_NEON)
    float32x4_t v_dot = vdupq_n_f32(0.0f);
    float32x4_t v_na = vdupq_n_f32(0.0f);
    float32x4_t v_nb = vdupq_n_f32(0.0f);

    for (; i + 4U <= n; i += 4U) {
        const float32x4_t va = vld1q_f32(a.data() + i);
        const float32x4_t vb = vld1q_f32(b.data() + i);
        v_dot = vfmaq_f32(v_dot, va, vb);
        v_na = vfmaq_f32(v_na, va, va);
        v_nb = vfmaq_f32(v_nb, vb, vb);
    }

    dot = vaddvq_f32(v_dot);
    norm_a = vaddvq_f32(v_na);
    norm_b = vaddvq_f32(v_nb);
#endif

    for (; i < n; ++i) {
        const float va = a[i];
        const float vb = b[i];
        dot += va * vb;
        norm_a += va * va;
        norm_b += vb * vb;
    }

    const float denom = std::sqrt(norm_a) * std::sqrt(norm_b);
    if (denom <= 1e-12f) {
        return 0.0f;
    }
    return dot / denom;
}

ApocryphaStatus NeonSimhashScanner::rerank_cosine_neon(
    const SparseMmapArena& arena,
    std::span<const float> query_embedding,
    std::span<const ScanCandidate> candidates,
    uint32_t final_k,
    std::vector<RankedResult>* out_results
) const noexcept {
    const std::span<const std::string_view> no_specs{};
    return rank_candidates_neon(arena, query_embedding, candidates, no_specs, final_k, out_results);
}

ApocryphaStatus NeonSimhashScanner::rank_candidates_neon(
    const SparseMmapArena& arena,
    std::span<const float> query_embedding,
    std::span<const ScanCandidate> candidates,
    std::span<const std::string_view> active_spec_ids,
    uint32_t final_k,
    std::vector<RankedResult>* out_results
) const noexcept {
    if (out_results == nullptr) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    out_results->clear();
    if (candidates.empty() || final_k == 0U) {
        return ApocryphaStatus::OK;
    }

    out_results->reserve(candidates.size());
    const bool use_cosine = !query_embedding.empty() && arena.embedding_dim() == query_embedding.size();

    for (const ScanCandidate& cand : candidates) {
        std::string_view agent_view{};
        if (arena.get_turn_view_for_agent(cand.turn_index, &agent_view) != ApocryphaStatus::OK) {
            // Skips TURN_FLAG_NOISE_QUARANTINED or out-of-range entries
            continue;
        }

        float score = 0.0f;
        if (use_cosine) {
            const std::span<const float> doc_emb = arena.get_embedding(cand.turn_index);
            if (doc_emb.size() == query_embedding.size()) {
                score = cosine_similarity_neon(query_embedding, doc_emb);
            } else {
                score = 1.0f - (static_cast<float>(cand.hamming_distance) / static_cast<float>(SIMHASH_BITS));
            }
        } else {
            score = 1.0f - (static_cast<float>(cand.hamming_distance) / static_cast<float>(SIMHASH_BITS));
        }

        // Priority boost for pages referencing active [SPEC-XX] identifiers
        if (!active_spec_ids.empty() && !agent_view.empty()) {
            float boost = 0.0f;
            for (const std::string_view spec_id : active_spec_ids) {
                if (!spec_id.empty() && agent_view.find(spec_id) != std::string_view::npos) {
                    boost += 0.25f;
                    if (boost >= 0.50f) {
                        break;
                    }
                }
            }
            score += boost;
        }

        out_results->push_back(RankedResult{cand.turn_index, cand.hamming_distance, score});
    }

    std::sort(out_results->begin(), out_results->end(), ranked_greater);

    if (out_results->size() > static_cast<size_t>(final_k)) {
        out_results->resize(static_cast<size_t>(final_k));
    }

    return ApocryphaStatus::OK;
}

ApocryphaStatus NeonSimhashScanner::search_hybrid(
    const SparseMmapArena& arena,
    std::string_view query_text,
    std::span<const float> query_embedding,
    uint32_t simhash_top_k,
    uint32_t final_k,
    std::vector<RankedResult>* out_results
) const noexcept {
    if (out_results == nullptr) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    out_results->clear();
    const std::span<const SimHash256> corpus = arena.simhashes();
    if (corpus.empty() || final_k == 0U) {
        return ApocryphaStatus::OK;
    }

    SimHash256 query_hash{};
    ApocryphaStatus status = compute_simhash(query_text, &query_hash);
    if (status != ApocryphaStatus::OK) {
        return status;
    }

    const uint32_t stage1_k = simhash_top_k > 0U ? simhash_top_k : DEFAULT_TOP_K_SIMHASH;
    std::vector<ScanCandidate> candidates{};
    status = scan_simhash_neon(corpus, query_hash, stage1_k, &candidates);
    if (status != ApocryphaStatus::OK) {
        return status;
    }

    return rerank_cosine_neon(arena, query_embedding, candidates, final_k, out_results);
}

} // namespace apocrypha
