#ifndef APOCRYPHA_CORDIS_HPP
#define APOCRYPHA_CORDIS_HPP

#include "apocrypha/blueprint.hpp"
#include "apocrypha/context.hpp"
#include "apocrypha/ipc_client.hpp"
#include "apocrypha/scanner.hpp"
#include "apocrypha/storage.hpp"
#include "apocrypha/types.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace apocrypha {

// ------------------------------------------------------------------------------
// Concrete RAII ResourceGuard (No Templates, No Exceptions)
// Invokes a cleanup callback deterministically on scope exit unless dismissed.
// ------------------------------------------------------------------------------
using CleanupCallbackFn = void (*)(void* context) noexcept;

class ResourceGuard {
public:
    ResourceGuard() noexcept = default;

    ResourceGuard(CleanupCallbackFn callback, void* context) noexcept
        : callback_(callback), context_(context), armed_(callback != nullptr) {}

    ~ResourceGuard() noexcept {
        run();
    }

    ResourceGuard(const ResourceGuard&) = delete;
    ResourceGuard& operator=(const ResourceGuard&) = delete;

    ResourceGuard(ResourceGuard&& other) noexcept
        : callback_(other.callback_), context_(other.context_), armed_(other.armed_) {
        other.dismiss();
    }

    ResourceGuard& operator=(ResourceGuard&& other) noexcept {
        if (this != &other) {
            run();
            callback_ = other.callback_;
            context_ = other.context_;
            armed_ = other.armed_;
            other.dismiss();
        }
        return *this;
    }

    void dismiss() noexcept {
        armed_ = false;
        callback_ = nullptr;
        context_ = nullptr;
    }

    void run() noexcept {
        if (armed_ && callback_ != nullptr) {
            CleanupCallbackFn fn = callback_;
            void* ctx = context_;
            dismiss();
            fn(ctx);
        }
    }

    [[nodiscard]] bool is_armed() const noexcept { return armed_; }

private:
    CleanupCallbackFn callback_ = nullptr;
    void*             context_ = nullptr;
    bool              armed_ = false;
};

// ------------------------------------------------------------------------------
// Cordis-cpp Host Integration Adapter (Header-Only, Zero Templates)
// ------------------------------------------------------------------------------
struct CordisAdapterConfig {
    ArenaConfig    arena{};
    std::string    kernel_prompt{};
    ComposeOptions compose_options{};
    int32_t        ipc_timeout_ms = DEFAULT_IPC_TIMEOUT_MS;
    IEmbedder*     embedder = nullptr; // Optional host embedding provider
};

struct CordisTurnSnapshot {
    uint32_t turn_index = 0U;
    size_t   unchanged_prefix_bytes = 0U;
    uint32_t estimated_tokens = 0U;
    bool     verifier_online = false;
};

class CordisContextAdapter {
public:
    CordisContextAdapter() noexcept = default;
    ~CordisContextAdapter() noexcept {
        shutdown();
    }

    CordisContextAdapter(const CordisContextAdapter&) = delete;
    CordisContextAdapter& operator=(const CordisContextAdapter&) = delete;

    [[nodiscard]] ApocryphaStatus initialize(const CordisAdapterConfig& config) noexcept {
        if (initialized_) {
            shutdown();
        }

        embedder_ = config.embedder;
        compose_options_ = config.compose_options;

        ApocryphaStatus status = arena_.open(config.arena);
        if (status != ApocryphaStatus::OK) {
            return status;
        }

        ResourceGuard arena_guard(&CordisContextAdapter::cleanup_arena_cb, this);

        blueprint_.attach_arena(&arena_);
        status = blueprint_.load_from_arena();
        if (status != ApocryphaStatus::OK && status != ApocryphaStatus::ERR_NOT_FOUND) {
            return status;
        }

        composer_.set_kernel_prompt(config.kernel_prompt);

        status = verifier_.configure_workspace(config.arena.workspace_dir, config.ipc_timeout_ms);
        if (status != ApocryphaStatus::OK) {
            return status;
        }

        arena_guard.dismiss();
        initialized_ = true;
        return ApocryphaStatus::OK;
    }

    void shutdown() noexcept {
        if (!initialized_ && !arena_.is_open()) {
            return;
        }
        blueprint_.set_observer(nullptr, nullptr);
        blueprint_.attach_arena(nullptr);
        if (arena_.is_open()) {
            (void)arena_.sync_all(false);
            arena_.close();
        }
        embedder_ = nullptr;
        initialized_ = false;
    }

    [[nodiscard]] bool is_initialized() const noexcept { return initialized_; }

    // Seals a single agent/user/tool turn and embeds it if an IEmbedder was supplied.
    [[nodiscard]] ApocryphaStatus record_turn(
        TurnRole role,
        std::string_view payload,
        uint8_t flags,
        uint32_t* out_turn_index
    ) noexcept {
        if (!initialized_) {
            return ApocryphaStatus::ERR_STATE_INVALID;
        }

        std::vector<float> embedding_buf{};
        std::span<const float> embedding_span{};

        if (embedder_ != nullptr && arena_.embedding_dim() > 0U &&
            embedder_->dimension() == arena_.embedding_dim()) {
            embedding_buf.resize(arena_.embedding_dim(), 0.0f);
            const ApocryphaStatus emb_status = embedder_->embed_text(payload, embedding_buf);
            if (emb_status == ApocryphaStatus::OK) {
                embedding_span = embedding_buf;
                flags = static_cast<uint8_t>(flags | TURN_FLAG_HAS_EMBEDDING);
            }
        }

        TurnAppendRequest req{};
        req.role = role;
        req.flags = flags;
        req.payload = payload;
        req.embedding = embedding_span;

        return arena_.append_sealed_turn(req, out_turn_index, nullptr);
    }

    // Prepares an Aperture B 4-slot prompt buffer for the next LLM step.
    [[nodiscard]] ApocryphaStatus prepare_step_context(
        std::string_view active_query,
        ComposedContext* out_context,
        CordisTurnSnapshot* out_snapshot
    ) noexcept {
        if (!initialized_ || out_context == nullptr) {
            return ApocryphaStatus::ERR_INVALID_ARG;
        }

        std::vector<float> query_emb{};
        std::span<const float> query_emb_span{};
        if (embedder_ != nullptr && arena_.embedding_dim() > 0U &&
            embedder_->dimension() == arena_.embedding_dim()) {
            query_emb.resize(arena_.embedding_dim(), 0.0f);
            if (embedder_->embed_text(active_query, query_emb) == ApocryphaStatus::OK) {
                query_emb_span = query_emb;
            }
        }

        const ApocryphaStatus status = composer_.compose(
            arena_,
            blueprint_,
            scanner_,
            active_query,
            query_emb_span,
            compose_options_,
            out_context
        );
        if (status != ApocryphaStatus::OK) {
            return status;
        }

        if (out_snapshot != nullptr) {
            out_snapshot->turn_index = arena_.turn_count();
            out_snapshot->unchanged_prefix_bytes = out_context->unchanged_prefix_bytes;
            out_snapshot->estimated_tokens = out_context->total_estimated_tokens;
            out_snapshot->verifier_online = verifier_.is_available();
        }

        return ApocryphaStatus::OK;
    }

    // Runs optional post-step tool verification; gracefully skips when daemon is offline.
    [[nodiscard]] ApocryphaStatus try_verify_math_and_tick(
        std::string_view task_id,
        std::string_view lhs_expr,
        std::string_view rhs_expr
    ) noexcept {
        if (!initialized_) {
            return ApocryphaStatus::ERR_STATE_INVALID;
        }

        bool equivalent = false;
        const ApocryphaStatus ipc_status = verifier_.math_verify(lhs_expr, rhs_expr, &equivalent);
        if (ipc_status != ApocryphaStatus::OK) {
            return ipc_status;
        }

        if (!equivalent) {
            return blueprint_.mark_task_failed(task_id, "Symbolic equivalence check failed");
        }

        return blueprint_.verify_task(task_id, "Verified via apocrypha-verifierd (SymEngine)");
    }

    [[nodiscard]] SparseMmapArena& arena() noexcept { return arena_; }
    [[nodiscard]] BlueprintMachine& blueprint() noexcept { return blueprint_; }
    [[nodiscard]] NeonSimhashScanner& scanner() noexcept { return scanner_; }
    [[nodiscard]] SlotComposer& composer() noexcept { return composer_; }
    [[nodiscard]] VerifierSocketClient& verifier() noexcept { return verifier_; }

private:
    static void cleanup_arena_cb(void* ctx) noexcept {
        if (ctx == nullptr) {
            return;
        }
        auto* self = static_cast<CordisContextAdapter*>(ctx);
        self->blueprint_.attach_arena(nullptr);
        self->arena_.close();
    }

    bool                 initialized_ = false;
    IEmbedder*           embedder_ = nullptr;
    ComposeOptions       compose_options_{};
    SparseMmapArena      arena_{};
    BlueprintMachine     blueprint_{};
    NeonSimhashScanner   scanner_{};
    SlotComposer         composer_{};
    VerifierSocketClient verifier_{};
};

} // namespace apocrypha

#endif // APOCRYPHA_CORDIS_HPP
