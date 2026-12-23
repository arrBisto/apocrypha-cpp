#ifndef APOCRYPHA_C_H
#define APOCRYPHA_C_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
    #if defined(APOCRYPHA_SHARED_BUILD)
        #define APOCRYPHA_API __declspec(dllexport)
    #else
        #define APOCRYPHA_API
    #endif
#else
    #if defined(APOCRYPHA_SHARED_BUILD)
        #define APOCRYPHA_API __attribute__((visibility("default")))
    #else
        #define APOCRYPHA_API
    #endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------- */
/* Opaque Engine Handle                                                       */
/* -------------------------------------------------------------------------- */
typedef struct apocrypha_engine apocrypha_engine_t;

/* -------------------------------------------------------------------------- */
/* Status Codes (mirror apocrypha::ApocryphaStatus)                           */
/* -------------------------------------------------------------------------- */
typedef enum apocrypha_status_e {
    APOCRYPHA_OK                      = 0,
    APOCRYPHA_ERR_INVALID_ARG         = -1,
    APOCRYPHA_ERR_IO                  = -2,
    APOCRYPHA_ERR_MMAP                = -3,
    APOCRYPHA_ERR_OUT_OF_SPACE        = -4,
    APOCRYPHA_ERR_CORRUPT_INDEX       = -5,
    APOCRYPHA_ERR_NOT_FOUND           = -6,
    APOCRYPHA_ERR_BUFFER_TOO_SMALL    = -7,
    APOCRYPHA_ERR_SOCKET              = -8,
    APOCRYPHA_ERR_DAEMON_OFFLINE      = -9,
    APOCRYPHA_ERR_TIMEOUT             = -10,
    APOCRYPHA_ERR_PROTOCOL            = -11,
    APOCRYPHA_ERR_VERIFICATION_FAILED = -12,
    APOCRYPHA_ERR_STATE_INVALID       = -13,
    APOCRYPHA_ERR_LIMIT_EXCEEDED      = -14,
    APOCRYPHA_ERR_NOT_SUPPORTED       = -15
} apocrypha_status_t;

typedef enum apocrypha_role_e {
    APOCRYPHA_ROLE_SYSTEM    = 0,
    APOCRYPHA_ROLE_USER      = 1,
    APOCRYPHA_ROLE_ASSISTANT = 2,
    APOCRYPHA_ROLE_TOOL      = 3,
    APOCRYPHA_ROLE_SUMMARY   = 4
} apocrypha_role_t;

typedef enum apocrypha_task_state_e {
    APOCRYPHA_TASK_PENDING       = 0,
    APOCRYPHA_TASK_ACTIVE        = 1,
    APOCRYPHA_TASK_DONE          = 2,
    APOCRYPHA_TASK_VERIFIED_DONE = 3
} apocrypha_task_state_t;

typedef enum apocrypha_delta_op_e {
    APOCRYPHA_DELTA_ADD_SPEC           = 0,
    APOCRYPHA_DELTA_UPDATE_SPEC        = 1,
    APOCRYPHA_DELTA_SET_STATE          = 2,
    APOCRYPHA_DELTA_ADD_GOTCHA         = 3,
    APOCRYPHA_DELTA_COLLAPSE_MILESTONE = 4
} apocrypha_delta_op_t;

typedef enum apocrypha_asm_arch_e {
    APOCRYPHA_ARCH_ARM64  = 0,
    APOCRYPHA_ARCH_X86_64 = 1
} apocrypha_asm_arch_t;

/* -------------------------------------------------------------------------- */
/* Configuration & Result Structures                                          */
/* -------------------------------------------------------------------------- */
typedef struct apocrypha_config_s {
    const char* workspace_dir;
    uint64_t    history_capacity_bytes;   /* 0 = default 256 MiB */
    uint64_t    blueprint_capacity_bytes; /* 0 = default 1 MiB */
    uint32_t    max_turns;                /* 0 = default 262144 */
    uint32_t    embedding_dim;            /* 0 = disable embedding sidecar */
    int32_t     ipc_timeout_ms;           /* 0 = default 250 ms */
} apocrypha_config_t;

typedef struct apocrypha_blueprint_event_s {
    apocrypha_delta_op_t   op;
    apocrypha_task_state_t new_state;
    uint64_t               revision;
    const char*            target_id;
    const char*            message;
} apocrypha_blueprint_event_t;

typedef void (*apocrypha_blueprint_observer_fn)(
    const apocrypha_blueprint_event_t* event,
    void* user_data
);

typedef struct apocrypha_compose_stats_s {
    size_t   total_bytes;
    size_t   unchanged_prefix_bytes;
    uint32_t total_estimated_tokens;
    size_t   slot_offsets[4];
    size_t   slot_lengths[4];
} apocrypha_compose_stats_t;

typedef struct apocrypha_emu_request_s {
    apocrypha_asm_arch_t arch;
    uint32_t             max_insns;       /* Capped strictly at 10000 */
    uint64_t             base_address;
    uint64_t             stack_address;
    uint64_t             initial_reg0;
    uint64_t             initial_reg1;
    const uint8_t*       code;
    size_t               code_length;
} apocrypha_emu_request_t;

typedef struct apocrypha_emu_result_s {
    uint64_t final_pc;
    uint64_t return_value;
    uint64_t reg1_value;
    uint32_t insns_executed;
    uint32_t uc_error_code;
} apocrypha_emu_result_t;

/* -------------------------------------------------------------------------- */
/* Lifecycle & Diagnostics                                                    */
/* -------------------------------------------------------------------------- */
APOCRYPHA_API const char* apocrypha_status_string(int32_t status);
APOCRYPHA_API int32_t apocrypha_neon_enabled(void);

APOCRYPHA_API int32_t apocrypha_engine_create(
    const apocrypha_config_t* config,
    apocrypha_engine_t** out_engine
);

APOCRYPHA_API void apocrypha_engine_destroy(apocrypha_engine_t* engine);

APOCRYPHA_API int32_t apocrypha_engine_sync(
    apocrypha_engine_t* engine,
    int32_t async_flush
);

/* -------------------------------------------------------------------------- */
/* Dual-Aperture Storage                                                      */
/* -------------------------------------------------------------------------- */
APOCRYPHA_API uint32_t apocrypha_turn_count(const apocrypha_engine_t* engine);

APOCRYPHA_API int32_t apocrypha_append_turn(
    apocrypha_engine_t* engine,
    apocrypha_role_t role,
    uint8_t flags,
    const char* utf8_payload,
    size_t payload_length,
    const float* embedding,
    uint32_t embedding_dim,
    uint32_t* out_turn_index
);

APOCRYPHA_API int32_t apocrypha_get_turn(
    const apocrypha_engine_t* engine,
    uint32_t turn_index,
    const char** out_utf8_ptr,
    size_t* out_length
);

/* -------------------------------------------------------------------------- */
/* Page 0 Live Blueprint State Machine                                        */
/* -------------------------------------------------------------------------- */
APOCRYPHA_API void apocrypha_set_blueprint_observer(
    apocrypha_engine_t* engine,
    apocrypha_blueprint_observer_fn callback,
    void* user_data
);

APOCRYPHA_API int32_t apocrypha_patch_blueprint(
    apocrypha_engine_t* engine,
    apocrypha_delta_op_t op,
    const char* id,
    const char* title,
    const char* detail,
    apocrypha_task_state_t state
);

APOCRYPHA_API int32_t apocrypha_untick_task(
    apocrypha_engine_t* engine,
    const char* task_id,
    const char* reason
);

APOCRYPHA_API int32_t apocrypha_verify_task(
    apocrypha_engine_t* engine,
    const char* task_id,
    const char* proof_note
);

APOCRYPHA_API int32_t apocrypha_render_blueprint(
    const apocrypha_engine_t* engine,
    char* out_buffer,
    size_t buffer_capacity,
    size_t* out_length
);

/* -------------------------------------------------------------------------- */
/* Aperture B Slot Composer                                                   */
/* -------------------------------------------------------------------------- */
APOCRYPHA_API int32_t apocrypha_set_kernel_prompt(
    apocrypha_engine_t* engine,
    const char* utf8_prompt,
    size_t prompt_length
);

APOCRYPHA_API int32_t apocrypha_compose_context(
    apocrypha_engine_t* engine,
    const char* query_utf8,
    size_t query_length,
    const float* query_embedding,
    uint32_t embedding_dim,
    uint32_t max_total_tokens,
    char* out_buffer,
    size_t buffer_capacity,
    apocrypha_compose_stats_t* out_stats
);

/* -------------------------------------------------------------------------- */
/* Verifier Co-Processor RPC (Gracefully Returns DAEMON_OFFLINE if Absent)    */
/* -------------------------------------------------------------------------- */
APOCRYPHA_API int32_t apocrypha_verifier_available(const apocrypha_engine_t* engine);

APOCRYPHA_API int32_t apocrypha_verifier_math_simplify(
    apocrypha_engine_t* engine,
    const char* expression,
    char* out_buffer,
    size_t buffer_capacity,
    size_t* out_length
);

APOCRYPHA_API int32_t apocrypha_verifier_math_verify(
    apocrypha_engine_t* engine,
    const char* lhs_expression,
    const char* rhs_expression,
    int32_t* out_equivalent
);

APOCRYPHA_API int32_t apocrypha_verifier_asm_disasm(
    apocrypha_engine_t* engine,
    apocrypha_asm_arch_t arch,
    uint64_t base_address,
    const uint8_t* code,
    size_t code_length,
    uint32_t max_insns,
    char* out_buffer,
    size_t buffer_capacity,
    size_t* out_length
);

APOCRYPHA_API int32_t apocrypha_verifier_asm_emulate(
    apocrypha_engine_t* engine,
    const apocrypha_emu_request_t* request,
    apocrypha_emu_result_t* out_result
);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* APOCRYPHA_C_H */
