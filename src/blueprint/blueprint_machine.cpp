#include "apocrypha/blueprint.hpp"

#include <cstring>

namespace apocrypha {

namespace {

std::string_view trim_whitespace(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r')) {
        s.remove_prefix(1U);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) {
        s.remove_suffix(1U);
    }
    return s;
}

bool extract_bracket_id(std::string_view line, std::string_view* out_id, std::string_view* out_rest) noexcept {
    const size_t open = line.find('[');
    if (open == std::string_view::npos) {
        return false;
    }
    const size_t close = line.find(']', open + 1U);
    if (close == std::string_view::npos || close <= open + 1U) {
        return false;
    }
    *out_id = line.substr(open + 1U, close - open - 1U);
    std::string_view rest = line.substr(close + 1U);
    if (!rest.empty() && rest.front() == ':') {
        rest.remove_prefix(1U);
    }
    *out_rest = trim_whitespace(rest);
    return true;
}

} // namespace

std::string_view BlueprintMachine::state_badge(TaskState state) noexcept {
    switch (state) {
        case TaskState::PENDING:       return "\xE2\xAC\x9C";                   // ⬜
        case TaskState::ACTIVE:        return "\xF0\x9F\x94\x84";               // 🔄
        case TaskState::DONE:          return "\xE2\x9C\x85";                   // ✅
        case TaskState::VERIFIED_DONE: return "\xF0\x9F\x9B\xA1\xEF\xB8\x8F\xE2\x9C\x85"; // 🛡️✅
    }
    return "\xE2\xAC\x9C";
}

void BlueprintMachine::attach_arena(SparseMmapArena* arena) noexcept {
    arena_ = arena;
}

void BlueprintMachine::set_observer(BlueprintObserverFn callback, void* user_data) noexcept {
    observer_ = callback;
    observer_user_data_ = user_data;
}

void BlueprintMachine::notify(
    DeltaOp op,
    std::string_view target_id,
    TaskState new_state,
    std::string_view message
) noexcept {
    if (observer_ == nullptr) {
        return;
    }
    BlueprintEvent ev{};
    ev.op = op;
    ev.target_id = target_id;
    ev.new_state = new_state;
    ev.message = message;
    ev.revision = revision_;
    observer_(&ev, observer_user_data_);
}

TaskEntry* BlueprintMachine::find_task_mut(std::string_view task_id) noexcept {
    for (TaskEntry& t : tasks_) {
        if (t.id == task_id) {
            return &t;
        }
    }
    return nullptr;
}

const TaskEntry* BlueprintMachine::find_task(std::string_view task_id) const noexcept {
    for (const TaskEntry& t : tasks_) {
        if (t.id == task_id) {
            return &t;
        }
    }
    return nullptr;
}

SpecEntry* BlueprintMachine::find_spec_mut(std::string_view spec_id) noexcept {
    for (SpecEntry& s : specs_) {
        if (s.id == spec_id) {
            return &s;
        }
    }
    return nullptr;
}

const SpecEntry* BlueprintMachine::find_spec(std::string_view spec_id) const noexcept {
    for (const SpecEntry& s : specs_) {
        if (s.id == spec_id) {
            return &s;
        }
    }
    return nullptr;
}

void BlueprintMachine::add_gotcha_internal(std::string_view id, std::string_view message) noexcept {
    for (GotchaEntry& g : gotchas_) {
        if (!id.empty() && g.id == id && g.message == message) {
            g.active = true;
            return;
        }
    }
    GotchaEntry entry{};
    entry.id = std::string(id);
    entry.message = std::string(message);
    entry.active = true;
    gotchas_.push_back(std::move(entry));
}

ApocryphaStatus BlueprintMachine::apply_patch(const BlueprintDelta& delta) noexcept {
    return patch_blueprint_delta(delta);
}

ApocryphaStatus BlueprintMachine::patch_blueprint_delta(const BlueprintDelta& delta) noexcept {
    if (delta.id.empty() && delta.op != DeltaOp::ADD_GOTCHA) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    switch (delta.op) {
        case DeltaOp::ADD_SPEC: {
            SpecEntry* existing = find_spec_mut(delta.id);
            if (existing != nullptr) {
                existing->text = std::string(delta.detail.empty() ? delta.title : delta.detail);
            } else {
                SpecEntry spec{};
                spec.id = std::string(delta.id);
                spec.text = std::string(delta.detail.empty() ? delta.title : delta.detail);
                specs_.push_back(std::move(spec));
            }
            ++revision_;
            const ApocryphaStatus sync_st = sync_to_arena();
            notify(DeltaOp::ADD_SPEC, delta.id, delta.state, delta.detail.empty() ? delta.title : delta.detail);
            return sync_st;
        }

        case DeltaOp::UPDATE_SPEC: {
            SpecEntry* existing = find_spec_mut(delta.id);
            if (existing == nullptr) {
                return ApocryphaStatus::ERR_NOT_FOUND;
            }
            existing->text = std::string(delta.detail.empty() ? delta.title : delta.detail);
            ++revision_;
            const ApocryphaStatus sync_st = sync_to_arena();
            notify(DeltaOp::UPDATE_SPEC, delta.id, delta.state, existing->text);
            return sync_st;
        }

        case DeltaOp::SET_STATE: {
            TaskEntry* task = find_task_mut(delta.id);
            if (task == nullptr) {
                TaskEntry created{};
                created.id = std::string(delta.id);
                created.title = std::string(delta.title.empty() ? delta.id : delta.title);
                created.note = std::string(delta.detail);
                created.state = delta.state;
                tasks_.push_back(std::move(created));
            } else {
                task->state = delta.state;
                if (!delta.title.empty()) {
                    task->title = std::string(delta.title);
                }
                if (!delta.detail.empty()) {
                    task->note = std::string(delta.detail);
                }
            }
            ++revision_;
            const ApocryphaStatus sync_st = sync_to_arena();
            notify(DeltaOp::SET_STATE, delta.id, delta.state, delta.detail.empty() ? delta.title : delta.detail);
            return sync_st;
        }

        case DeltaOp::ADD_GOTCHA: {
            const std::string_view msg = delta.detail.empty() ? delta.title : delta.detail;
            if (msg.empty()) {
                return ApocryphaStatus::ERR_INVALID_ARG;
            }
            add_gotcha_internal(delta.id.empty() ? "GOTCHA" : delta.id, msg);
            ++revision_;
            const ApocryphaStatus sync_st = sync_to_arena();
            notify(DeltaOp::ADD_GOTCHA, delta.id.empty() ? "GOTCHA" : delta.id, delta.state, msg);
            return sync_st;
        }

        case DeltaOp::COLLAPSE_MILESTONE: {
            std::string summary = std::string(delta.detail.empty() ? delta.title : delta.detail);
            size_t collapsed_count = 0U;

            std::vector<TaskEntry> remaining{};
            remaining.reserve(tasks_.size());
            for (TaskEntry& t : tasks_) {
                if (t.state == TaskState::DONE || t.state == TaskState::VERIFIED_DONE) {
                    ++collapsed_count;
                } else {
                    remaining.push_back(std::move(t));
                }
            }
            tasks_ = std::move(remaining);

            if (summary.empty()) {
                summary = "Collapsed completed tasks: " + std::to_string(collapsed_count);
            } else {
                summary += " (" + std::to_string(collapsed_count) + " tasks)";
            }

            MilestoneEntry ms{};
            ms.id = std::string(delta.id);
            ms.summary = std::move(summary);
            const std::string ms_summary_copy = ms.summary;
            milestones_.push_back(std::move(ms));

            ++revision_;
            const ApocryphaStatus sync_st = sync_to_arena();
            notify(DeltaOp::COLLAPSE_MILESTONE, delta.id, TaskState::DONE, ms_summary_copy);
            return sync_st;
        }
    }

    return ApocryphaStatus::ERR_INVALID_ARG;
}

ApocryphaStatus BlueprintMachine::untick_task(
    std::string_view task_id,
    std::string_view reason
) noexcept {
    TaskEntry* task = find_task_mut(task_id);
    if (task == nullptr) {
        return ApocryphaStatus::ERR_NOT_FOUND;
    }

    task->state = TaskState::ACTIVE;
    const std::string_view effective_reason = reason.empty() ? "Regression or manual untick" : reason;
    task->note = std::string(effective_reason);

    std::string tripwire = "Task [";
    tripwire.append(task_id.data(), task_id.size());
    tripwire.append("] reopened: ");
    tripwire.append(effective_reason.data(), effective_reason.size());
    add_gotcha_internal(task_id, tripwire);

    ++revision_;
    const ApocryphaStatus sync_st = sync_to_arena();
    notify(DeltaOp::ADD_GOTCHA, task_id, TaskState::ACTIVE, tripwire);
    return sync_st;
}

ApocryphaStatus BlueprintMachine::mark_task_failed(
    std::string_view task_id,
    std::string_view failure_detail
) noexcept {
    TaskEntry* task = find_task_mut(task_id);
    if (task != nullptr) {
        task->state = TaskState::ACTIVE;
        task->note = std::string(failure_detail);
    }

    std::string tripwire = "Failure on [";
    tripwire.append(task_id.data(), task_id.size());
    tripwire.append("]: ");
    tripwire.append(failure_detail.data(), failure_detail.size());
    add_gotcha_internal(task_id, tripwire);

    ++revision_;
    const ApocryphaStatus sync_st = sync_to_arena();
    notify(DeltaOp::ADD_GOTCHA, task_id, TaskState::ACTIVE, tripwire);
    return sync_st;
}

ApocryphaStatus BlueprintMachine::verify_task(
    std::string_view task_id,
    std::string_view proof_note
) noexcept {
    BlueprintDelta delta{};
    delta.op = DeltaOp::SET_STATE;
    delta.id = task_id;
    delta.detail = proof_note.empty() ? "Verified" : proof_note;
    delta.state = TaskState::VERIFIED_DONE;
    return patch_blueprint_delta(delta);
}

ApocryphaStatus BlueprintMachine::render_page0(std::string* out_markdown) const noexcept {
    if (out_markdown == nullptr) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    std::string md{};
    md.reserve(1024U);
    md.append("# PAGE 0 BLUEPRINT\n");

    if (!specs_.empty()) {
        md.append("\n## SPECS\n");
        for (const SpecEntry& s : specs_) {
            md.append("- [");
            md.append(s.id);
            md.append("] ");
            md.append(s.text);
            md.push_back('\n');
        }
    }

    if (!gotchas_.empty()) {
        bool any_active = false;
        for (const GotchaEntry& g : gotchas_) {
            if (g.active) {
                any_active = true;
                break;
            }
        }
        if (any_active) {
            md.append("\n## GOTCHAS\n");
            for (const GotchaEntry& g : gotchas_) {
                if (!g.active) {
                    continue;
                }
                md.append("- \xE2\x9A\xA0\xEF\xB8\x8F ACTIVE GOTCHA ["); // ⚠️
                md.append(g.id);
                md.append("]: ");
                md.append(g.message);
                md.push_back('\n');
            }
        }
    }

    if (!tasks_.empty()) {
        md.append("\n## TASKS\n");
        for (const TaskEntry& t : tasks_) {
            md.append("- ");
            md.append(state_badge(t.state));
            md.append(" [");
            md.append(t.id);
            md.append("] ");
            md.append(t.title);
            if (!t.note.empty()) {
                md.append(" — ");
                md.append(t.note);
            }
            md.push_back('\n');
        }
    }

    if (!milestones_.empty()) {
        md.append("\n## MILESTONES\n");
        for (const MilestoneEntry& m : milestones_) {
            md.append("- [");
            md.append(m.id);
            md.append("] ");
            md.append(m.summary);
            md.push_back('\n');
        }
    }

    *out_markdown = std::move(md);
    return ApocryphaStatus::OK;
}

ApocryphaStatus BlueprintMachine::sync_to_arena() noexcept {
    if (arena_ == nullptr || !arena_->is_open()) {
        return ApocryphaStatus::OK;
    }

    std::string markdown{};
    const ApocryphaStatus render_st = render_page0(&markdown);
    if (render_st != ApocryphaStatus::OK) {
        return render_st;
    }
    return arena_->write_blueprint(markdown);
}

ApocryphaStatus BlueprintMachine::load_from_arena() noexcept {
    if (arena_ == nullptr || !arena_->is_open()) {
        return ApocryphaStatus::ERR_STATE_INVALID;
    }
    const std::string_view view = arena_->blueprint_view();
    if (view.empty()) {
        return ApocryphaStatus::ERR_NOT_FOUND;
    }
    return load_from_markdown(view);
}

ApocryphaStatus BlueprintMachine::load_from_markdown(std::string_view markdown) noexcept {
    reset();

    enum class Section : uint8_t { NONE, SPECS, GOTCHAS, TASKS, MILESTONES };
    Section section = Section::NONE;

    size_t pos = 0U;
    while (pos < markdown.size()) {
        const size_t nl = markdown.find('\n', pos);
        const size_t end = (nl == std::string_view::npos) ? markdown.size() : nl;
        const std::string_view line = trim_whitespace(markdown.substr(pos, end - pos));
        pos = (nl == std::string_view::npos) ? markdown.size() : (nl + 1U);

        if (line.empty()) {
            continue;
        }
        if (line == "## SPECS") {
            section = Section::SPECS;
            continue;
        }
        if (line == "## GOTCHAS") {
            section = Section::GOTCHAS;
            continue;
        }
        if (line == "## TASKS") {
            section = Section::TASKS;
            continue;
        }
        if (line == "## MILESTONES") {
            section = Section::MILESTONES;
            continue;
        }
        if (line.size() < 3U || line.substr(0U, 2U) != "- ") {
            continue;
        }

        const std::string_view body = line.substr(2U);
        std::string_view id{};
        std::string_view rest{};
        if (!extract_bracket_id(body, &id, &rest)) {
            continue;
        }

        if (section == Section::SPECS) {
            specs_.push_back(SpecEntry{std::string(id), std::string(rest)});
        } else if (section == Section::GOTCHAS) {
            gotchas_.push_back(GotchaEntry{std::string(id), std::string(rest), true});
        } else if (section == Section::MILESTONES) {
            milestones_.push_back(MilestoneEntry{std::string(id), std::string(rest)});
        } else if (section == Section::TASKS) {
            TaskState st = TaskState::PENDING;
            if (body.find(state_badge(TaskState::VERIFIED_DONE)) != std::string_view::npos) {
                st = TaskState::VERIFIED_DONE;
            } else if (body.find(state_badge(TaskState::DONE)) != std::string_view::npos) {
                st = TaskState::DONE;
            } else if (body.find(state_badge(TaskState::ACTIVE)) != std::string_view::npos) {
                st = TaskState::ACTIVE;
            }

            std::string_view title = rest;
            std::string_view note{};
            const std::string_view sep = " \xE2\x80\x94 "; // " — "
            const size_t sep_pos = rest.find(sep);
            if (sep_pos != std::string_view::npos) {
                title = trim_whitespace(rest.substr(0U, sep_pos));
                note = trim_whitespace(rest.substr(sep_pos + sep.size()));
            }
            tasks_.push_back(TaskEntry{std::string(id), std::string(title), std::string(note), st});
        }
    }

    return ApocryphaStatus::OK;
}

void BlueprintMachine::reset() noexcept {
    specs_.clear();
    tasks_.clear();
    gotchas_.clear();
    milestones_.clear();
}

} // namespace apocrypha
