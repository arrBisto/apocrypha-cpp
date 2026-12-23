#ifndef APOCRYPHA_BLUEPRINT_HPP
#define APOCRYPHA_BLUEPRINT_HPP

#include "apocrypha/storage.hpp"
#include "apocrypha/types.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace apocrypha {

struct SpecEntry {
    std::string id{};
    std::string text{};
};

struct TaskEntry {
    std::string id{};
    std::string title{};
    std::string note{};
    TaskState   state = TaskState::PENDING;
};

struct GotchaEntry {
    std::string id{};
    std::string message{};
    bool        active = true;
};

struct MilestoneEntry {
    std::string id{};
    std::string summary{};
};

class BlueprintMachine : public IPatcher {
public:
    BlueprintMachine() noexcept = default;
    ~BlueprintMachine() noexcept override = default;

    // Attaches to a live SparseMmapArena (blueprint.mmap Page 0). May be null for standalone mode.
    void attach_arena(SparseMmapArena* arena) noexcept;

    void set_observer(BlueprintObserverFn callback, void* user_data) noexcept;

    // IPatcher implementation & surgical line-level delta engine
    [[nodiscard]] ApocryphaStatus apply_patch(const BlueprintDelta& delta) noexcept override;
    [[nodiscard]] ApocryphaStatus patch_blueprint_delta(const BlueprintDelta& delta) noexcept;

    // Convenience task lifecycle operations
    [[nodiscard]] ApocryphaStatus untick_task(
        std::string_view task_id,
        std::string_view reason
    ) noexcept;

    [[nodiscard]] ApocryphaStatus mark_task_failed(
        std::string_view task_id,
        std::string_view failure_detail
    ) noexcept;

    [[nodiscard]] ApocryphaStatus verify_task(
        std::string_view task_id,
        std::string_view proof_note
    ) noexcept;

    // State queries
    [[nodiscard]] uint64_t revision() const noexcept { return revision_; }
    [[nodiscard]] std::span<const SpecEntry> specs() const noexcept { return specs_; }
    [[nodiscard]] std::span<const TaskEntry> tasks() const noexcept { return tasks_; }
    [[nodiscard]] std::span<const GotchaEntry> gotchas() const noexcept { return gotchas_; }
    [[nodiscard]] std::span<const MilestoneEntry> milestones() const noexcept { return milestones_; }
    [[nodiscard]] const TaskEntry* find_task(std::string_view task_id) const noexcept;
    [[nodiscard]] const SpecEntry* find_spec(std::string_view spec_id) const noexcept;

    // Serialization to/from Page 0 markdown format
    [[nodiscard]] ApocryphaStatus render_page0(std::string* out_markdown) const noexcept;
    [[nodiscard]] ApocryphaStatus sync_to_arena() noexcept;
    [[nodiscard]] ApocryphaStatus load_from_arena() noexcept;
    [[nodiscard]] ApocryphaStatus load_from_markdown(std::string_view markdown) noexcept;

    void reset() noexcept;

    // Emoji badge helper ("⬜", "🔄", "✅", "🛡️✅")
    [[nodiscard]] static std::string_view state_badge(TaskState state) noexcept;

private:
    void notify(DeltaOp op, std::string_view target_id, TaskState new_state, std::string_view message) noexcept;
    [[nodiscard]] TaskEntry* find_task_mut(std::string_view task_id) noexcept;
    [[nodiscard]] SpecEntry* find_spec_mut(std::string_view spec_id) noexcept;
    void add_gotcha_internal(std::string_view id, std::string_view message) noexcept;

    SparseMmapArena*           arena_ = nullptr;
    BlueprintObserverFn        observer_ = nullptr;
    void*                      observer_user_data_ = nullptr;
    uint64_t                   revision_ = 0U;

    std::vector<SpecEntry>      specs_{};
    std::vector<TaskEntry>      tasks_{};
    std::vector<GotchaEntry>    gotchas_{};
    std::vector<MilestoneEntry> milestones_{};
};

} // namespace apocrypha

#endif // APOCRYPHA_BLUEPRINT_HPP
