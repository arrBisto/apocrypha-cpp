#include "apocrypha/apocrypha_c.h"
#include "apocrypha/blueprint.hpp"
#include "apocrypha/context.hpp"
#include "apocrypha/ipc_client.hpp"
#include "apocrypha/scanner.hpp"
#include "apocrypha/storage.hpp"

#include <cstring>
#include <new>
#include <string>

struct apocrypha_engine {
    apocrypha::SparseMmapArena      arena{};
    apocrypha::BlueprintMachine     blueprint{};
    apocrypha::NeonSimhashScanner   scanner{};
    apocrypha::SlotComposer         composer{};
    apocrypha::VerifierSocketClient verifier{};

    apocrypha_blueprint_observer_fn c_observer = nullptr;
    void*                           c_observer_user_data = nullptr;
};

namespace {

void bridge_observer(const apocrypha::BlueprintEvent* ev, void* user_data) {
    auto* engine = static_cast<apocrypha_engine*>(user_data);
    if (engine == nullptr || engine->c_observer == nullptr || ev == nullptr) {
        return;
    }

    const std::string target_id_str(ev->target_id);
    const std::string msg_str(ev->message);

    apocrypha_blueprint_event_t c_ev{};
    c_ev.op = static_cast<apocrypha_delta_op_t>(ev->op);
    c_ev.new_state = static_cast<apocrypha_task_state_t>(ev->new_state);
    c_ev.revision = ev->revision;
    c_ev.target_id = target_id_str.c_str();
    c_ev.message = msg_str.c_str();

    engine->c_observer(&c_ev, engine->c_observer_user_data);
}

std::string_view safe_cstr(const char* s) noexcept {
    return s != nullptr ? std::string_view(s) : std::string_view{};
}

} // namespace

extern "C" {

const char* apocrypha_status_string(int32_t status) {
    return apocrypha::status_to_string(static_cast<apocrypha::ApocryphaStatus>(status));
}

int32_t apocrypha_neon_enabled(void) {
    return apocrypha::NeonSimhashScanner::using_neon_backend() ? 1 : 0;
}

int32_t apocrypha_engine_create(
    const apocrypha_config_t* config,
    apocrypha_engine_t** out_engine
) {
    if (config == nullptr || config->workspace_dir == nullptr || out_engine == nullptr) {
        return APOCRYPHA_ERR_INVALID_ARG;
    }

    *out_engine = nullptr;

    apocrypha_engine* eng = new (std::nothrow) apocrypha_engine();
    if (eng == nullptr) {
        return APOCRYPHA_ERR_OUT_OF_SPACE;
    }

    apocrypha::ArenaConfig arena_cfg{};
    arena_cfg.workspace_dir = config->workspace_dir;
    arena_cfg.history_capacity_bytes = config->history_capacity_bytes;
    arena_cfg.blueprint_capacity_bytes = config->blueprint_capacity_bytes;
    arena_cfg.max_turns = config->max_turns;
    arena_cfg.embedding_dim = config->embedding_dim;

    apocrypha::ApocryphaStatus st = eng->arena.open(arena_cfg);
    if (st != apocrypha::ApocryphaStatus::OK) {
        delete eng;
        return static_cast<int32_t>(st);
    }

    eng->blueprint.attach_arena(&eng->arena);
    const apocrypha::ApocryphaStatus load_st = eng->blueprint.load_from_arena();
    if (load_st != apocrypha::ApocryphaStatus::OK && load_st != apocrypha::ApocryphaStatus::ERR_NOT_FOUND) {
        delete eng;
        return static_cast<int32_t>(load_st);
    }

    const int32_t timeout_ms = config->ipc_timeout_ms > 0
        ? config->ipc_timeout_ms
        : apocrypha::DEFAULT_IPC_TIMEOUT_MS;
    st = eng->verifier.configure_workspace(config->workspace_dir, timeout_ms);
    if (st != apocrypha::ApocryphaStatus::OK) {
        delete eng;
        return static_cast<int32_t>(st);
    }

    *out_engine = eng;
    return APOCRYPHA_OK;
}

void apocrypha_engine_destroy(apocrypha_engine_t* engine) {
    if (engine == nullptr) {
        return;
    }
    engine->blueprint.set_observer(nullptr, nullptr);
    engine->blueprint.attach_arena(nullptr);
    (void)engine->arena.sync_all(false);
    engine->arena.close();
    delete engine;
}

int32_t apocrypha_engine_sync(apocrypha_engine_t* engine, int32_t async_flush) {
    if (engine == nullptr) {
        return APOCRYPHA_ERR_INVALID_ARG;
    }
    return static_cast<int32_t>(engine->arena.sync_all(async_flush != 0));
}

uint32_t apocrypha_turn_count(const apocrypha_engine_t* engine) {
    if (engine == nullptr) {
        return 0U;
    }
    return engine->arena.turn_count();
}

int32_t apocrypha_append_turn(
    apocrypha_engine_t* engine,
    apocrypha_role_t role,
    uint8_t flags,
    const char* utf8_payload,
    size_t payload_length,
    const float* embedding,
    uint32_t embedding_dim,
    uint32_t* out_turn_index
) {
    if (engine == nullptr || (utf8_payload == nullptr && payload_length > 0U)) {
        return APOCRYPHA_ERR_INVALID_ARG;
    }

    apocrypha::TurnAppendRequest req{};
    req.role = static_cast<apocrypha::TurnRole>(role);
    req.flags = flags;
    req.payload = (utf8_payload != nullptr && payload_length > 0U)
        ? std::string_view(utf8_payload, payload_length)
        : std::string_view{};

    if (embedding != nullptr && embedding_dim > 0U) {
        req.embedding = std::span<const float>(embedding, embedding_dim);
    }

    return static_cast<int32_t>(engine->arena.append_sealed_turn(req, out_turn_index, nullptr));
}

int32_t apocrypha_get_turn(
    const apocrypha_engine_t* engine,
    uint32_t turn_index,
    const char** out_utf8_ptr,
    size_t* out_length
) {
    if (engine == nullptr || out_utf8_ptr == nullptr || out_length == nullptr) {
        return APOCRYPHA_ERR_INVALID_ARG;
    }

    std::string_view view{};
    const apocrypha::ApocryphaStatus st = engine->arena.get_turn_view(turn_index, &view);
    if (st != apocrypha::ApocryphaStatus::OK) {
        return static_cast<int32_t>(st);
    }
    *out_utf8_ptr = view.data();
    *out_length = view.size();
    return APOCRYPHA_OK;
}

void apocrypha_set_blueprint_observer(
    apocrypha_engine_t* engine,
    apocrypha_blueprint_observer_fn callback,
    void* user_data
) {
    if (engine == nullptr) {
        return;
    }
    engine->c_observer = callback;
    engine->c_observer_user_data = user_data;
    if (callback != nullptr) {
        engine->blueprint.set_observer(&bridge_observer, engine);
    } else {
        engine->blueprint.set_observer(nullptr, nullptr);
    }
}

int32_t apocrypha_patch_blueprint(
    apocrypha_engine_t* engine,
    apocrypha_delta_op_t op,
    const char* id,
    const char* title,
    const char* detail,
    apocrypha_task_state_t state
) {
    if (engine == nullptr) {
        return APOCRYPHA_ERR_INVALID_ARG;
    }

    apocrypha::BlueprintDelta delta{};
    delta.op = static_cast<apocrypha::DeltaOp>(op);
    delta.id = safe_cstr(id);
    delta.title = safe_cstr(title);
    delta.detail = safe_cstr(detail);
    delta.state = static_cast<apocrypha::TaskState>(state);

    return static_cast<int32_t>(engine->blueprint.patch_blueprint_delta(delta));
}

int32_t apocrypha_untick_task(
    apocrypha_engine_t* engine,
    const char* task_id,
    const char* reason
) {
    if (engine == nullptr || task_id == nullptr) {
        return APOCRYPHA_ERR_INVALID_ARG;
    }
    return static_cast<int32_t>(engine->blueprint.untick_task(task_id, safe_cstr(reason)));
}

int32_t apocrypha_verify_task(
    apocrypha_engine_t* engine,
    const char* task_id,
    const char* proof_note
) {
    if (engine == nullptr || task_id == nullptr) {
        return APOCRYPHA_ERR_INVALID_ARG;
    }
    return static_cast<int32_t>(engine->blueprint.verify_task(task_id, safe_cstr(proof_note)));
}

int32_t apocrypha_render_blueprint(
    const apocrypha_engine_t* engine,
    char* out_buffer,
    size_t buffer_capacity,
    size_t* out_length
) {
    if (engine == nullptr || out_buffer == nullptr || buffer_capacity == 0U) {
        return APOCRYPHA_ERR_INVALID_ARG;
    }

    std::string markdown{};
    const apocrypha::ApocryphaStatus st = engine->blueprint.render_page0(&markdown);
    if (st != apocrypha::ApocryphaStatus::OK) {
        return static_cast<int32_t>(st);
    }

    if (out_length != nullptr) {
        *out_length = markdown.size();
    }
    if (markdown.size() + 1U > buffer_capacity) {
        return APOCRYPHA_ERR_BUFFER_TOO_SMALL;
    }

    if (!markdown.empty()) {
        std::memcpy(out_buffer, markdown.data(), markdown.size());
    }
    out_buffer[markdown.size()] = '\0';
    return APOCRYPHA_OK;
}

int32_t apocrypha_set_kernel_prompt(
    apocrypha_engine_t* engine,
    const char* utf8_prompt,
    size_t prompt_length
) {
    if (engine == nullptr || (utf8_prompt == nullptr && prompt_length > 0U)) {
        return APOCRYPHA_ERR_INVALID_ARG;
    }
    const std::string_view prompt = (utf8_prompt != nullptr && prompt_length > 0U)
        ? std::string_view(utf8_prompt, prompt_length)
        : std::string_view{};
    engine->composer.set_kernel_prompt(prompt);
    return APOCRYPHA_OK;
}

int32_t apocrypha_compose_context(
    apocrypha_engine_t* engine,
    const char* query_utf8,
    size_t query_length,
    const float* query_embedding,
    uint32_t embedding_dim,
    uint32_t max_total_tokens,
    char* out_buffer,
    size_t buffer_capacity,
    apocrypha_compose_stats_t* out_stats
) {
    if (engine == nullptr || out_buffer == nullptr || buffer_capacity == 0U) {
        return APOCRYPHA_ERR_INVALID_ARG;
    }

    apocrypha::ComposeOptions opts{};
    if (max_total_tokens > 0U) {
        opts.max_total_tokens = max_total_tokens;
    }

    const std::string_view query = (query_utf8 != nullptr && query_length > 0U)
        ? std::string_view(query_utf8, query_length)
        : std::string_view{};
    const std::span<const float> emb = (query_embedding != nullptr && embedding_dim > 0U)
        ? std::span<const float>(query_embedding, embedding_dim)
        : std::span<const float>{};

    apocrypha::ComposedContext ctx{};
    const apocrypha::ApocryphaStatus st = engine->composer.compose(
        engine->arena,
        engine->blueprint,
        engine->scanner,
        query,
        emb,
        opts,
        &ctx
    );
    if (st != apocrypha::ApocryphaStatus::OK) {
        return static_cast<int32_t>(st);
    }

    if (out_stats != nullptr) {
        out_stats->total_bytes = ctx.buffer.size();
        out_stats->unchanged_prefix_bytes = ctx.unchanged_prefix_bytes;
        out_stats->total_estimated_tokens = ctx.total_estimated_tokens;
        for (size_t i = 0U; i < 4U; ++i) {
            out_stats->slot_offsets[i] = ctx.slots[i].offset;
            out_stats->slot_lengths[i] = ctx.slots[i].length;
        }
    }

    if (ctx.buffer.size() + 1U > buffer_capacity) {
        return APOCRYPHA_ERR_BUFFER_TOO_SMALL;
    }

    if (!ctx.buffer.empty()) {
        std::memcpy(out_buffer, ctx.buffer.data(), ctx.buffer.size());
    }
    out_buffer[ctx.buffer.size()] = '\0';
    return APOCRYPHA_OK;
}

int32_t apocrypha_verifier_available(const apocrypha_engine_t* engine) {
    if (engine == nullptr) {
        return 0;
    }
    return engine->verifier.is_available() ? 1 : 0;
}

int32_t apocrypha_verifier_math_simplify(
    apocrypha_engine_t* engine,
    const char* expression,
    char* out_buffer,
    size_t buffer_capacity,
    size_t* out_length
) {
    if (engine == nullptr || expression == nullptr || out_buffer == nullptr || buffer_capacity == 0U) {
        return APOCRYPHA_ERR_INVALID_ARG;
    }
    return static_cast<int32_t>(engine->verifier.math_simplify(
        expression,
        std::span<char>(out_buffer, buffer_capacity),
        out_length
    ));
}

int32_t apocrypha_verifier_math_verify(
    apocrypha_engine_t* engine,
    const char* lhs_expression,
    const char* rhs_expression,
    int32_t* out_equivalent
) {
    if (engine == nullptr || lhs_expression == nullptr || rhs_expression == nullptr || out_equivalent == nullptr) {
        return APOCRYPHA_ERR_INVALID_ARG;
    }
    bool eq = false;
    const apocrypha::ApocryphaStatus st = engine->verifier.math_verify(lhs_expression, rhs_expression, &eq);
    if (st == apocrypha::ApocryphaStatus::OK) {
        *out_equivalent = eq ? 1 : 0;
    }
    return static_cast<int32_t>(st);
}

int32_t apocrypha_verifier_asm_disasm(
    apocrypha_engine_t* engine,
    apocrypha_asm_arch_t arch,
    uint64_t base_address,
    const uint8_t* code,
    size_t code_length,
    uint32_t max_insns,
    char* out_buffer,
    size_t buffer_capacity,
    size_t* out_length
) {
    if (engine == nullptr || code == nullptr || code_length == 0U ||
        out_buffer == nullptr || buffer_capacity == 0U) {
        return APOCRYPHA_ERR_INVALID_ARG;
    }
    return static_cast<int32_t>(engine->verifier.asm_disasm(
        static_cast<apocrypha::AsmArch>(arch),
        base_address,
        std::span<const uint8_t>(code, code_length),
        max_insns,
        std::span<char>(out_buffer, buffer_capacity),
        out_length
    ));
}

int32_t apocrypha_verifier_asm_emulate(
    apocrypha_engine_t* engine,
    const apocrypha_emu_request_t* request,
    apocrypha_emu_result_t* out_result
) {
    if (engine == nullptr || request == nullptr || request->code == nullptr ||
        request->code_length == 0U || out_result == nullptr) {
        return APOCRYPHA_ERR_INVALID_ARG;
    }

    apocrypha::AsmEmulateRequestHeader hdr{};
    hdr.arch = static_cast<uint8_t>(request->arch);
    hdr.max_insns = request->max_insns;
    hdr.base_address = request->base_address;
    hdr.stack_address = request->stack_address;
    hdr.initial_reg0 = request->initial_reg0;
    hdr.initial_reg1 = request->initial_reg1;
    hdr.code_length = static_cast<uint32_t>(request->code_length);

    apocrypha::AsmEmulateResponsePayload res{};
    const apocrypha::ApocryphaStatus st = engine->verifier.asm_emulate(
        hdr,
        std::span<const uint8_t>(request->code, request->code_length),
        &res
    );
    if (st != apocrypha::ApocryphaStatus::OK) {
        return static_cast<int32_t>(st);
    }

    out_result->final_pc = res.final_pc;
    out_result->return_value = res.return_value;
    out_result->reg1_value = res.reg1_value;
    out_result->insns_executed = res.insns_executed;
    out_result->uc_error_code = res.uc_error_code;
    return APOCRYPHA_OK;
}

} // extern "C"
