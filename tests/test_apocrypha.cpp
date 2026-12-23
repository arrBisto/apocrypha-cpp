#include "apocrypha/apocrypha.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {

int g_failures = 0;

void check_impl(bool condition, const char* expr, int line) {
    if (!condition) {
        std::fprintf(stderr, "[FAIL] line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define CHECK(expr) check_impl((expr), #expr, __LINE__)

struct ObserverRecord {
    int count = 0;
    apocrypha::DeltaOp last_op = apocrypha::DeltaOp::ADD_SPEC;
    apocrypha::TaskState last_state = apocrypha::TaskState::PENDING;
    std::string last_id{};
    std::string last_message{};
};

void test_observer(const apocrypha::BlueprintEvent* ev, void* user_data) {
    auto* rec = static_cast<ObserverRecord*>(user_data);
    if (rec == nullptr || ev == nullptr) {
        return;
    }
    ++rec->count;
    rec->last_op = ev->op;
    rec->last_state = ev->new_state;
    rec->last_id = std::string(ev->target_id);
    rec->last_message = std::string(ev->message);
}

std::string make_temp_dir(const char* name) {
    std::string dir = "/tmp/apocrypha_test_";
    dir.append(name);
    dir.push_back('_');
    dir.append(std::to_string(static_cast<long long>(::getpid())));
    (void)::mkdir(dir.c_str(), 0755);
    return dir;
}

void test_message_pointer_layout() {
    std::printf("Running test_message_pointer_layout...\n");
    static_assert(sizeof(apocrypha::MessagePointer) == 26, "MessagePointer must be 26 bytes");
    CHECK(sizeof(apocrypha::MessagePointer) == 26U);
    CHECK(offsetof(apocrypha::MessagePointer, byte_offset) == 0U);
    CHECK(offsetof(apocrypha::MessagePointer, byte_length) == 8U);
    CHECK(offsetof(apocrypha::MessagePointer, turn_id) == 12U);
    CHECK(offsetof(apocrypha::MessagePointer, token_count) == 16U);
    CHECK(offsetof(apocrypha::MessagePointer, timestamp_sec) == 20U);
    CHECK(offsetof(apocrypha::MessagePointer, role) == 24U);
    CHECK(offsetof(apocrypha::MessagePointer, flags) == 25U);
}

void test_sparse_mmap_persistence_and_quarantine() {
    std::printf("Running test_sparse_mmap_persistence_and_quarantine...\n");
    const std::string dir = make_temp_dir("mmap");

    apocrypha::ArenaConfig cfg{};
    cfg.workspace_dir = dir;
    cfg.history_capacity_bytes = 8ULL * 1024ULL * 1024ULL;
    cfg.max_turns = 1024U;
    cfg.embedding_dim = 4U;

    {
        apocrypha::SparseMmapArena arena{};
        CHECK(arena.open(cfg) == apocrypha::ApocryphaStatus::OK);

        const float emb0[4] = {1.0f, 0.0f, 0.0f, 0.0f};
        const float emb1[4] = {0.0f, 1.0f, 0.0f, 0.0f};
        uint32_t idx0 = 99U;
        uint32_t idx1 = 99U;

        CHECK(arena.append_sealed_turn(
            {apocrypha::TurnRole::USER, 0U, 0U, 1000U, "Primary [SPEC-01] invariant", nullptr, emb0},
            &idx0
        ) == apocrypha::ApocryphaStatus::OK);

        CHECK(arena.append_sealed_turn(
            {apocrypha::TurnRole::TOOL, apocrypha::TURN_FLAG_NOISE_QUARANTINED, 0U, 1001U, "noisy stdout dump", nullptr, emb1},
            &idx1
        ) == apocrypha::ApocryphaStatus::OK);

        CHECK(idx0 == 0U);
        CHECK(idx1 == 1U);
        CHECK(arena.turn_count() == 2U);
        CHECK(arena.sync_all(false) == apocrypha::ApocryphaStatus::OK);
    }

    // Reopen and verify zero-copy persistence + quarantine filtering
    {
        apocrypha::SparseMmapArena reopened{};
        CHECK(reopened.open(cfg) == apocrypha::ApocryphaStatus::OK);
        CHECK(reopened.turn_count() == 2U);

        std::string_view ui_view0{};
        std::string_view ui_view1{};
        CHECK(reopened.get_turn_view(0U, &ui_view0) == apocrypha::ApocryphaStatus::OK);
        CHECK(reopened.get_turn_view(1U, &ui_view1) == apocrypha::ApocryphaStatus::OK);
        CHECK(ui_view0 == "Primary [SPEC-01] invariant");
        CHECK(ui_view1 == "noisy stdout dump");

        std::string_view agent_view0{};
        std::string_view agent_view1{};
        CHECK(reopened.get_turn_view_for_agent(0U, &agent_view0) == apocrypha::ApocryphaStatus::OK);
        CHECK(reopened.get_turn_view_for_agent(1U, &agent_view1) == apocrypha::ApocryphaStatus::ERR_NOT_FOUND);
        CHECK(reopened.is_turn_quarantined(1U));

        // Verify dense embedding survived reload
        const std::span<const float> emb0_loaded = reopened.get_embedding(0U);
        CHECK(emb0_loaded.size() == 4U);
        CHECK(emb0_loaded[0] == 1.0f);
    }
}

void test_simhash_100k_scan_and_spec_boost() {
    std::printf("Running test_simhash_100k_scan_and_spec_boost...\n");
    constexpr size_t CORPUS_COUNT = 100000U;
    std::vector<apocrypha::SimHash256> corpus(CORPUS_COUNT);

    // Deterministic synthetic 256-bit fingerprints
    uint64_t seed = 0xDEADBEEFCAFEBABEULL;
    for (size_t i = 0U; i < CORPUS_COUNT; ++i) {
        for (size_t w = 0U; w < 4U; ++w) {
            seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
            std::memcpy(corpus[i].bytes.data() + w * 8U, &seed, 8U);
        }
    }

    apocrypha::SimHash256 query{};
    CHECK(apocrypha::NeonSimhashScanner::compute_simhash("arm64 neon simhash paging engine", &query) ==
          apocrypha::ApocryphaStatus::OK);

    // Inject exact match and near match (1 bit flipped)
    corpus[42424] = query;
    corpus[77777] = query;
    corpus[77777].bytes[0] ^= 0x01U;

    apocrypha::NeonSimhashScanner scanner{};
    std::vector<apocrypha::ScanCandidate> candidates{};

    const auto t0 = std::chrono::steady_clock::now();
    CHECK(scanner.scan_simhash_neon(corpus, query, 64U, &candidates) == apocrypha::ApocryphaStatus::OK);
    const auto t1 = std::chrono::steady_clock::now();
    const double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    std::printf("  100k SimHash scan (%s): %.2f ms, top-0 idx=%u dist=%u\n",
                apocrypha::NeonSimhashScanner::using_neon_backend() ? "NEON" : "scalar",
                ms,
                candidates.empty() ? 0U : candidates[0].turn_index,
                candidates.empty() ? 0U : candidates[0].hamming_distance);

    CHECK(candidates.size() == 64U);
    CHECK(candidates[0].turn_index == 42424U);
    CHECK(candidates[0].hamming_distance == 0U);
    CHECK(candidates[1].turn_index == 77777U);
    CHECK(candidates[1].hamming_distance == 1U);

    // Verify cosine ranking + [SPEC-XX] priority boost + quarantine skip
    const std::string dir = make_temp_dir("rank");
    apocrypha::ArenaConfig cfg{};
    cfg.workspace_dir = dir;
    cfg.history_capacity_bytes = 2ULL * 1024ULL * 1024ULL;
    cfg.max_turns = 64U;
    cfg.embedding_dim = 4U;

    apocrypha::SparseMmapArena arena{};
    CHECK(arena.open(cfg) == apocrypha::ApocryphaStatus::OK);

    const float q_emb[4] = {1.0f, 0.0f, 0.0f, 0.0f};
    const float doc_a[4] = {0.90f, 0.43f, 0.0f, 0.0f};
    const float doc_b[4] = {0.85f, 0.52f, 0.0f, 0.0f};
    const float doc_q[4] = {1.00f, 0.00f, 0.0f, 0.0f};

    (void)arena.append_sealed_turn({apocrypha::TurnRole::ASSISTANT, 0U, 0U, 10U, "plain doc without spec", nullptr, doc_a});
    (void)arena.append_sealed_turn({apocrypha::TurnRole::ASSISTANT, 0U, 0U, 11U, "anchored to [SPEC-07]", nullptr, doc_b});
    (void)arena.append_sealed_turn({apocrypha::TurnRole::TOOL, apocrypha::TURN_FLAG_NOISE_QUARANTINED, 0U, 12U, "quarantined [SPEC-07]", nullptr, doc_q});

    const std::vector<apocrypha::ScanCandidate> cands = {{0U, 2U}, {1U, 2U}, {2U, 0U}};
    const std::string_view specs[1] = {"SPEC-07"};
    std::vector<apocrypha::RankedResult> ranked{};
    CHECK(scanner.rank_candidates_neon(arena, q_emb, cands, specs, 3U, &ranked) == apocrypha::ApocryphaStatus::OK);
    CHECK(ranked.size() == 2U); // quarantined index 2 excluded
    CHECK(ranked[0].turn_index == 1U); // boosted by SPEC-07
}

void test_blueprint_machine_and_gotcha_tripwire() {
    std::printf("Running test_blueprint_machine_and_gotcha_tripwire...\n");
    const std::string dir = make_temp_dir("bp");
    apocrypha::ArenaConfig cfg{};
    cfg.workspace_dir = dir;
    cfg.history_capacity_bytes = 2ULL * 1024ULL * 1024ULL;
    cfg.max_turns = 64U;

    apocrypha::SparseMmapArena arena{};
    CHECK(arena.open(cfg) == apocrypha::ApocryphaStatus::OK);

    ObserverRecord obs{};
    apocrypha::BlueprintMachine bp{};
    bp.attach_arena(&arena);
    bp.set_observer(&test_observer, &obs);

    CHECK(bp.patch_blueprint_delta({apocrypha::DeltaOp::ADD_SPEC, "SPEC-01", "", "Zero-copy mmap", apocrypha::TaskState::PENDING}) == apocrypha::ApocryphaStatus::OK);
    CHECK(bp.patch_blueprint_delta({apocrypha::DeltaOp::UPDATE_SPEC, "SPEC-01", "", "Zero-copy sparse mmap 256MB", apocrypha::TaskState::PENDING}) == apocrypha::ApocryphaStatus::OK);
    CHECK(bp.patch_blueprint_delta({apocrypha::DeltaOp::SET_STATE, "T-01", "Build arena", "done", apocrypha::TaskState::DONE}) == apocrypha::ApocryphaStatus::OK);
    CHECK(bp.patch_blueprint_delta({apocrypha::DeltaOp::SET_STATE, "T-02", "Verify NEON", "proof", apocrypha::TaskState::VERIFIED_DONE}) == apocrypha::ApocryphaStatus::OK);

    CHECK(bp.untick_task("T-02", "Regression in x86 fallback") == apocrypha::ApocryphaStatus::OK);
    const apocrypha::TaskEntry* t2 = bp.find_task("T-02");
    CHECK(t2 != nullptr && t2->state == apocrypha::TaskState::ACTIVE);
    CHECK(obs.last_op == apocrypha::DeltaOp::ADD_GOTCHA);
    CHECK(obs.last_state == apocrypha::TaskState::ACTIVE);
    CHECK(obs.count == 5);

    std::string md{};
    CHECK(bp.render_page0(&md) == apocrypha::ApocryphaStatus::OK);
    CHECK(md.find("ACTIVE GOTCHA") != std::string::npos);

    // Collapse completed milestone (should collapse T-01, preserve ACTIVE T-02)
    CHECK(bp.patch_blueprint_delta({apocrypha::DeltaOp::COLLAPSE_MILESTONE, "M-01", "Core storage milestone", "", apocrypha::TaskState::DONE}) == apocrypha::ApocryphaStatus::OK);
    CHECK(bp.find_task("T-01") == nullptr);
    CHECK(bp.find_task("T-02") != nullptr);
    CHECK(bp.milestones().size() == 1U);

    // Reload blueprint from mmap Page 0
    apocrypha::BlueprintMachine reloaded{};
    reloaded.attach_arena(&arena);
    CHECK(reloaded.load_from_arena() == apocrypha::ApocryphaStatus::OK);
    CHECK(reloaded.specs().size() == 1U);
    CHECK(reloaded.gotchas().size() == 1U);
    CHECK(reloaded.milestones().size() == 1U);
    CHECK(reloaded.find_task("T-02") != nullptr);
}

void test_slot_composer_kv_prefix_reuse() {
    std::printf("Running test_slot_composer_kv_prefix_reuse...\n");
    const std::string dir = make_temp_dir("ctx");
    apocrypha::ArenaConfig cfg{};
    cfg.workspace_dir = dir;
    cfg.history_capacity_bytes = 2ULL * 1024ULL * 1024ULL;
    cfg.max_turns = 128U;

    apocrypha::SparseMmapArena arena{};
    CHECK(arena.open(cfg) == apocrypha::ApocryphaStatus::OK);

    apocrypha::BlueprintMachine bp{};
    bp.attach_arena(&arena);
    CHECK(bp.patch_blueprint_delta({apocrypha::DeltaOp::ADD_SPEC, "SPEC-02", "", "Stable KV prefix", apocrypha::TaskState::PENDING}) == apocrypha::ApocryphaStatus::OK);
    CHECK(bp.patch_blueprint_delta({apocrypha::DeltaOp::ADD_GOTCHA, "G-01", "", "Do not reorder Slot 1 or Slot 2", apocrypha::TaskState::ACTIVE}) == apocrypha::ApocryphaStatus::OK);

    (void)arena.append_sealed_turn({apocrypha::TurnRole::USER, 0U, 0U, 1U, "Early context turn about [SPEC-02] KV cache", nullptr, {}});
    (void)arena.append_sealed_turn({apocrypha::TurnRole::TOOL, apocrypha::TURN_FLAG_NOISE_QUARANTINED, 0U, 2U, "QUARANTINED_SECRET_NOISE", nullptr, {}});
    (void)arena.append_sealed_turn({apocrypha::TurnRole::ASSISTANT, 0U, 0U, 3U, "Recent turn A", nullptr, {}});

    apocrypha::NeonSimhashScanner scanner{};
    apocrypha::SlotComposer composer{};
    composer.set_kernel_prompt("SYSTEM_KERNEL_PROMPT_IMMUTABLE");

    apocrypha::ComposeOptions opts{};
    opts.max_total_tokens = 2048U;
    opts.rolling_tail_min_turns = 1U;

    apocrypha::ComposedContext ctx1{};
    CHECK(composer.compose(arena, bp, scanner, "SPEC-02 KV cache", {}, opts, &ctx1) == apocrypha::ApocryphaStatus::OK);
    CHECK(ctx1.unchanged_prefix_bytes == 0U);
    CHECK(ctx1.buffer.find("QUARANTINED_SECRET_NOISE") == std::string::npos);
    CHECK(ctx1.slot_view(apocrypha::SlotId::SLOT_3_SWAP_FRAME).find("ACTIVE GOTCHA") != std::string_view::npos);

    // Append a new rolling tail turn; SLOT 1 + SLOT 2 + SLOT 3 prefix must remain byte-identical!
    (void)arena.append_sealed_turn({apocrypha::TurnRole::USER, 0U, 0U, 4U, "Recent turn B", nullptr, {}});
    apocrypha::ComposedContext ctx2{};
    CHECK(composer.compose(arena, bp, scanner, "SPEC-02 KV cache", {}, opts, &ctx2) == apocrypha::ApocryphaStatus::OK);

    const size_t expected_stable_prefix = ctx1.slots[0].length + ctx1.slots[1].length + ctx1.slots[2].length;
    CHECK(ctx2.unchanged_prefix_bytes >= expected_stable_prefix);
    std::printf("  KV-cache unchanged_prefix_bytes: %zu (stable slots 1-3: %zu)\n",
                ctx2.unchanged_prefix_bytes, expected_stable_prefix);
}

void test_ipc_offline_and_framing_roundtrip() {
    std::printf("Running test_ipc_offline_and_framing_roundtrip...\n");
    const std::string dir = make_temp_dir("ipc");

    // 1. Offline graceful degradation check
    apocrypha::VerifierSocketClient client{};
    CHECK(client.configure_workspace(dir, 100) == apocrypha::ApocryphaStatus::OK);
    CHECK(!client.is_available());
    CHECK(client.ping() == apocrypha::ApocryphaStatus::DAEMON_UNAVAILABLE);

    // 2. Local loopback mock AF_UNIX framing server for wire-protocol test
    const std::string sock_path = dir + "/apocrypha_verifier.sock";
    (void)::unlink(sock_path.c_str());

    const int listen_fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(listen_fd >= 0);
    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, sock_path.data(), sock_path.size());
    CHECK(::bind(listen_fd, reinterpret_cast<const struct sockaddr*>(&addr), sizeof(addr)) == 0);
    CHECK(::listen(listen_fd, 4) == 0);

    std::thread server_thread([listen_fd]() {
        const int cfd = ::accept(listen_fd, nullptr, nullptr);
        if (cfd < 0) {
            return;
        }
        apocrypha::VerifierPacketHeader hdr{};
        if (::recv(cfd, &hdr, sizeof(hdr), MSG_WAITALL) == static_cast<ssize_t>(sizeof(hdr))) {
            std::vector<uint8_t> req(hdr.payload_length);
            if (!req.empty()) {
                (void)::recv(cfd, req.data(), req.size(), MSG_WAITALL);
            }
            const char reply[] = "x**2 + 2*x + 1";
            apocrypha::VerifierPacketHeader resp{};
            resp.magic = apocrypha::IPC_MAGIC;
            resp.version = apocrypha::FORMAT_VERSION;
            resp.opcode = hdr.opcode;
            resp.status = static_cast<int32_t>(apocrypha::ApocryphaStatus::OK);
            resp.payload_length = static_cast<uint32_t>(sizeof(reply) - 1U);
            (void)::send(cfd, &resp, sizeof(resp), MSG_NOSIGNAL);
            (void)::send(cfd, reply, sizeof(reply) - 1U, MSG_NOSIGNAL);
        }
        (void)::close(cfd);
    });

    char out[128]{};
    size_t out_len = 0U;
    CHECK(client.math_simplify("(x + 1)^2", out, &out_len) == apocrypha::ApocryphaStatus::OK);
    CHECK(std::string_view(out, out_len) == "x**2 + 2*x + 1");

    server_thread.join();
    (void)::close(listen_fd);
    (void)::unlink(sock_path.c_str());
}

void test_c_abi_smoke() {
    std::printf("Running test_c_abi_smoke...\n");
    const std::string dir = make_temp_dir("cabi");
    apocrypha_config_t cfg{};
    cfg.workspace_dir = dir.c_str();
    cfg.history_capacity_bytes = 2ULL * 1024ULL * 1024ULL;
    cfg.max_turns = 128U;

    apocrypha_engine_t* eng = nullptr;
    CHECK(apocrypha_engine_create(&cfg, &eng) == APOCRYPHA_OK);
    CHECK(eng != nullptr);

    uint32_t turn_idx = 0U;
    const char msg[] = "Hello from C ABI";
    CHECK(apocrypha_append_turn(eng, APOCRYPHA_ROLE_USER, 0U, msg, sizeof(msg) - 1U, nullptr, 0U, &turn_idx) == APOCRYPHA_OK);
    CHECK(apocrypha_turn_count(eng) == 1U);

    const char* ptr = nullptr;
    size_t len = 0U;
    CHECK(apocrypha_get_turn(eng, turn_idx, &ptr, &len) == APOCRYPHA_OK);
    CHECK(std::string_view(ptr, len) == "Hello from C ABI");

    CHECK(apocrypha_patch_blueprint(eng, APOCRYPHA_DELTA_SET_STATE, "T-10", "C ABI Task", "", APOCRYPHA_TASK_DONE) == APOCRYPHA_OK);
    CHECK(apocrypha_verify_task(eng, "T-10", "checked") == APOCRYPHA_OK);
    CHECK(apocrypha_verifier_available(eng) == 0);

    apocrypha_engine_destroy(eng);
}

#if defined(APOCRYPHA_HAS_VERIFIERD) && defined(APOCRYPHA_VERIFIERD_PATH)
void test_live_verifierd_integration() {
    std::printf("Running test_live_verifierd_integration...\n");
    const std::string dir = make_temp_dir("vd");
    const pid_t pid = ::fork();
    if (pid == 0) {
        ::execl(APOCRYPHA_VERIFIERD_PATH, APOCRYPHA_VERIFIERD_PATH, "--workspace", dir.c_str(), nullptr);
        ::_exit(127);
    }
    CHECK(pid > 0);

    apocrypha::VerifierSocketClient client{};
    CHECK(client.configure_workspace(dir, 500) == apocrypha::ApocryphaStatus::OK);

    bool ready = false;
    for (int attempt = 0; attempt < 40; ++attempt) {
        if (client.is_available()) {
            ready = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    CHECK(ready);

    if (ready) {
        char buf[512]{};
        size_t len = 0U;
        CHECK(client.math_simplify("(x + 1)**2", buf, &len) == apocrypha::ApocryphaStatus::OK);
        bool eq = false;
        CHECK(client.math_verify("(x + 1)**2", "x**2 + 2*x + 1", &eq) == apocrypha::ApocryphaStatus::OK);
        CHECK(eq);

        // x86_64: mov rax, rdi; add rax, rsi; ret
        const uint8_t x86_code[] = {0x48, 0x89, 0xF8, 0x48, 0x01, 0xF0};
        CHECK(client.asm_disasm(apocrypha::AsmArch::X86_64, 0x1000, x86_code, 0U, buf, &len) == apocrypha::ApocryphaStatus::OK);
        CHECK(std::string_view(buf, len).find("add") != std::string_view::npos);

        apocrypha::AsmEmulateRequestHeader emu{};
        emu.arch = static_cast<uint8_t>(apocrypha::AsmArch::X86_64);
        emu.max_insns = 10000U;
        emu.base_address = 0x1000000ULL;
        emu.initial_reg0 = 40ULL;
        emu.initial_reg1 = 2ULL;
        apocrypha::AsmEmulateResponsePayload res{};
        CHECK(client.asm_emulate(emu, x86_code, &res) == apocrypha::ApocryphaStatus::OK);
        CHECK(res.return_value == 42ULL);
    }

    (void)::kill(pid, SIGTERM);
    (void)::waitpid(pid, nullptr, 0);
}
#endif

} // namespace

int main() {
    test_message_pointer_layout();
    test_sparse_mmap_persistence_and_quarantine();
    test_simhash_100k_scan_and_spec_boost();
    test_blueprint_machine_and_gotcha_tripwire();
    test_slot_composer_kv_prefix_reuse();
    test_ipc_offline_and_framing_roundtrip();
    test_c_abi_smoke();

#if defined(APOCRYPHA_HAS_VERIFIERD) && defined(APOCRYPHA_VERIFIERD_PATH)
    test_live_verifierd_integration();
#endif

    if (g_failures == 0) {
        std::printf("ALL apocrypha_tests PASSED.\n");
        return 0;
    }
    std::fprintf(stderr, "apocrypha_tests FAILED with %d failure(s).\n", g_failures);
    return 1;
}
