#ifndef APOCRYPHA_SCANNER_HPP
#define APOCRYPHA_SCANNER_HPP

#include "apocrypha/storage.hpp"
#include "apocrypha/types.hpp"

#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace apocrypha {

struct ScanCandidate {
    uint32_t turn_index = 0U;
    uint32_t hamming_distance = SIMHASH_BITS;
};

struct RankedResult {
    uint32_t turn_index = 0U;
    uint32_t hamming_distance = SIMHASH_BITS;
    float    cosine_score = 0.0f;
};

class NeonSimhashScanner {
public:
    NeonSimhashScanner() noexcept = default;
    ~NeonSimhashScanner() noexcept = default;

    // Runtime compile-target indicator: true when built with ARM64 NEON intrinsics
    [[nodiscard]] static bool using_neon_backend() noexcept;

    // Computes a deterministic 256-bit token-feature SimHash fingerprint.
    [[nodiscard]] static ApocryphaStatus compute_simhash(
        std::string_view text,
        SimHash256* out_hash
    ) noexcept;

    // 256-bit Hamming distance using veorq_u8 + vcntq_u8 on ARM64 NEON,
    // or portable popcount fallback otherwise.
    [[nodiscard]] static uint32_t hamming_distance_neon(
        const SimHash256& a,
        const SimHash256& b
    ) noexcept;

    // Stage 1: Scans 100k+ contiguous 256-bit SimHashes and retains top_k lowest Hamming distance hits.
    [[nodiscard]] ApocryphaStatus scan_simhash_neon(
        std::span<const SimHash256> corpus,
        const SimHash256& query,
        uint32_t top_k,
        std::vector<ScanCandidate>* out_candidates
    ) const noexcept;

    // Cosine similarity using vfmaq_f32 fused multiply-add on ARM64 NEON,
    // or scalar fallback otherwise.
    [[nodiscard]] static float cosine_similarity_neon(
        std::span<const float> a,
        std::span<const float> b
    ) noexcept;

    // Stage 2: Re-ranks Stage 1 candidates using dense float32 embeddings in history.emb.
    [[nodiscard]] ApocryphaStatus rerank_cosine_neon(
        const SparseMmapArena& arena,
        std::span<const float> query_embedding,
        std::span<const ScanCandidate> candidates,
        uint32_t final_k,
        std::vector<RankedResult>* out_results
    ) const noexcept;

    // Stage 2 (Spec-Aware): Re-ranks candidates using NEON vfmaq_f32 cosine similarity,
    // skips TURN_FLAG_NOISE_QUARANTINED pages, and boosts entries matching active [SPEC-XX] IDs.
    [[nodiscard]] ApocryphaStatus rank_candidates_neon(
        const SparseMmapArena& arena,
        std::span<const float> query_embedding,
        std::span<const ScanCandidate> candidates,
        std::span<const std::string_view> active_spec_ids,
        uint32_t final_k,
        std::vector<RankedResult>* out_results
    ) const noexcept;

    // Full two-stage retrieval pipeline:
    // Stage 1 filters corpus down to simhash_top_k (default 64).
    // Stage 2 re-ranks with cosine similarity if query_embedding is provided and arena has embeddings.
    [[nodiscard]] ApocryphaStatus search_hybrid(
        const SparseMmapArena& arena,
        std::string_view query_text,
        std::span<const float> query_embedding,
        uint32_t simhash_top_k,
        uint32_t final_k,
        std::vector<RankedResult>* out_results
    ) const noexcept;
};

} // namespace apocrypha

#endif // APOCRYPHA_SCANNER_HPP
