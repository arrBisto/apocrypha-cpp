#include "apocrypha/apocrypha.hpp"

#include <cstdio>
#include <string>
#include <vector>

int main() {
    apocrypha::ArenaConfig cfg{};
    cfg.workspace_dir = "/tmp/apocrypha_minimal_demo";
    cfg.history_capacity_bytes = 16ULL * 1024ULL * 1024ULL;
    cfg.max_turns = 1024U;

    apocrypha::SparseMmapArena arena{};
    if (arena.open(cfg) != apocrypha::ApocryphaStatus::OK) {
        std::fprintf(stderr, "Failed to open arena: %s\n", arena.last_error().message.data());
        return 1;
    }

    apocrypha::BlueprintMachine bp{};
    bp.attach_arena(&arena);
    (void)bp.patch_blueprint_delta({apocrypha::DeltaOp::ADD_SPEC, "SPEC-01", "", "Zero-copy mmap persistence", apocrypha::TaskState::PENDING});
    (void)bp.patch_blueprint_delta({apocrypha::DeltaOp::SET_STATE, "T-01", "Verify NEON SimHash paging", "Ready", apocrypha::TaskState::VERIFIED_DONE});

    uint32_t turn_id = 0U;
    (void)arena.append_sealed_turn({apocrypha::TurnRole::USER, 0U, 0U, 0U, "Design [SPEC-01] sparse mmap paging engine", nullptr, {}}, &turn_id);
    (void)arena.append_sealed_turn({apocrypha::TurnRole::ASSISTANT, 0U, 0U, 0U, "Implemented 26-byte MessagePointer index and NEON scanner.", nullptr, {}}, &turn_id);
    (void)arena.append_sealed_turn({apocrypha::TurnRole::USER, 0U, 0U, 0U, "Now compose the prompt context for KV-cache reuse.", nullptr, {}}, &turn_id);

    apocrypha::NeonSimhashScanner scanner{};
    std::vector<apocrypha::RankedResult> hits{};
    (void)scanner.search_hybrid(arena, "SPEC-01 sparse mmap", {}, 64U, 4U, &hits);

    apocrypha::SlotComposer composer{};
    composer.set_kernel_prompt("You are a deterministic C++20 systems agent.");

    apocrypha::ComposedContext ctx1{};
    apocrypha::ComposedContext ctx2{};
    const apocrypha::ComposeOptions opts{};
    (void)composer.compose(arena, bp, scanner, "SPEC-01 mmap paging", {}, opts, &ctx1);
    (void)arena.append_sealed_turn({apocrypha::TurnRole::ASSISTANT, 0U, 0U, 0U, "Context composed cleanly.", nullptr, {}}, &turn_id);
    (void)composer.compose(arena, bp, scanner, "SPEC-01 mmap paging", {}, opts, &ctx2);

    std::string page0{};
    (void)bp.render_page0(&page0);

    std::printf("=== Apocrypha Minimal Harness ===\n");
    std::printf("NEON backend: %s\n", apocrypha::NeonSimhashScanner::using_neon_backend() ? "ARM64 NEON" : "x86_64 scalar");
    std::printf("Turns stored: %u (hits: %zu)\n", arena.turn_count(), hits.size());
    std::printf("KV-cache unchanged_prefix_bytes: %zu / %zu\n\n", ctx2.unchanged_prefix_bytes, ctx2.buffer.size());
    std::printf("%s", page0.c_str());

    (void)arena.sync_all(false);
    return 0;
}
