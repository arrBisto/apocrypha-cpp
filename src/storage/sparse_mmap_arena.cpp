#include "apocrypha/storage.hpp"
#include "apocrypha/scanner.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <utility>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace apocrypha {

namespace {

constexpr uint32_t CRC32_POLY = 0xEDB88320U;
constexpr size_t BLUEPRINT_HEADER_BYTES = 8U; // [uint32_t magic][uint32_t used_bytes]
constexpr uint32_t BLUEPRINT_MAGIC = 0x30505041U; // "APP0"

uint32_t compute_crc32(const uint8_t* data, size_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; ++i) {
        crc ^= static_cast<uint32_t>(data[i]);
        for (uint32_t bit = 0U; bit < 8U; ++bit) {
            const uint32_t mask = static_cast<uint32_t>(-static_cast<int32_t>(crc & 1U));
            crc = (crc >> 1U) ^ (CRC32_POLY & mask);
        }
    }
    return ~crc;
}

uint64_t align_up_8(uint64_t value) noexcept {
    return (value + 7ULL) & ~7ULL;
}

ApocryphaStatus ensure_directory_recursive(std::string_view dir_path) noexcept {
    if (dir_path.empty()) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    std::string current{};
    current.reserve(dir_path.size());

    for (size_t i = 0U; i < dir_path.size(); ++i) {
        const char ch = dir_path[i];
        current.push_back(ch);
        if (ch == '/' && current.size() > 1U) {
            if (::mkdir(current.c_str(), 0755) != 0 && errno != EEXIST) {
                return ApocryphaStatus::ERR_IO;
            }
        }
    }

    if (::mkdir(current.c_str(), 0755) != 0 && errno != EEXIST) {
        return ApocryphaStatus::ERR_IO;
    }

    return ApocryphaStatus::OK;
}

std::string join_path(std::string_view dir, std::string_view name) {
    std::string out{};
    out.reserve(dir.size() + 1U + name.size());
    out.append(dir.data(), dir.size());
    if (!out.empty() && out.back() != '/') {
        out.push_back('/');
    }
    out.append(name.data(), name.size());
    return out;
}

uint32_t current_unix_seconds() noexcept {
    const std::time_t now = std::time(nullptr);
    if (now < 0) {
        return 0U;
    }
    return static_cast<uint32_t>(now);
}

void unmap_and_close(uint8_t** base, uint64_t* size, int* fd) noexcept {
    if (*base != nullptr && *base != MAP_FAILED && *size > 0U) {
        (void)::munmap(*base, static_cast<size_t>(*size));
    }
    *base = nullptr;
    *size = 0U;
    if (*fd >= 0) {
        (void)::close(*fd);
        *fd = -1;
    }
}

} // namespace

// ------------------------------------------------------------------------------
// Shared type helpers declared in types.hpp
// ------------------------------------------------------------------------------
const char* status_to_string(ApocryphaStatus status) noexcept {
    switch (status) {
        case ApocryphaStatus::OK:                      return "OK";
        case ApocryphaStatus::ERR_INVALID_ARG:         return "ERR_INVALID_ARG";
        case ApocryphaStatus::ERR_IO:                  return "ERR_IO";
        case ApocryphaStatus::ERR_MMAP:                return "ERR_MMAP";
        case ApocryphaStatus::ERR_OUT_OF_SPACE:        return "ERR_OUT_OF_SPACE";
        case ApocryphaStatus::ERR_CORRUPT_INDEX:       return "ERR_CORRUPT_INDEX";
        case ApocryphaStatus::ERR_NOT_FOUND:           return "ERR_NOT_FOUND";
        case ApocryphaStatus::ERR_BUFFER_TOO_SMALL:    return "ERR_BUFFER_TOO_SMALL";
        case ApocryphaStatus::ERR_SOCKET:              return "ERR_SOCKET";
        case ApocryphaStatus::ERR_DAEMON_OFFLINE:      return "DAEMON_UNAVAILABLE";
        case ApocryphaStatus::ERR_TIMEOUT:             return "ERR_TIMEOUT";
        case ApocryphaStatus::ERR_PROTOCOL:            return "ERR_PROTOCOL";
        case ApocryphaStatus::ERR_VERIFICATION_FAILED: return "ERR_VERIFICATION_FAILED";
        case ApocryphaStatus::ERR_STATE_INVALID:       return "ERR_STATE_INVALID";
        case ApocryphaStatus::ERR_LIMIT_EXCEEDED:      return "ERR_LIMIT_EXCEEDED";
        case ApocryphaStatus::ERR_NOT_SUPPORTED:       return "ERR_NOT_SUPPORTED";
    }
    return "UNKNOWN_STATUS";
}

ApocryphaError ApocryphaError::make(ApocryphaStatus c, int32_t err, std::string_view msg) noexcept {
    ApocryphaError out{};
    out.code = c;
    out.sys_errno = err;
    const size_t copy_len = msg.size() < (out.message.size() - 1U) ? msg.size() : (out.message.size() - 1U);
    if (copy_len > 0U) {
        std::memcpy(out.message.data(), msg.data(), copy_len);
    }
    out.message[copy_len] = '\0';
    return out;
}

uint32_t estimate_token_count(std::string_view text) noexcept {
    if (text.empty()) {
        return 0U;
    }
    return static_cast<uint32_t>((text.size() + 3U) / 4U);
}

// ------------------------------------------------------------------------------
// SparseMmapArena
// ------------------------------------------------------------------------------
SparseMmapArena::~SparseMmapArena() noexcept {
    close();
}

SparseMmapArena::SparseMmapArena(SparseMmapArena&& other) noexcept {
    move_from(std::move(other));
}

SparseMmapArena& SparseMmapArena::operator=(SparseMmapArena&& other) noexcept {
    if (this != &other) {
        close();
        move_from(std::move(other));
    }
    return *this;
}

void SparseMmapArena::move_from(SparseMmapArena&& other) noexcept {
    is_open_ = other.is_open_;
    workspace_dir_ = std::move(other.workspace_dir_);

    history_fd_ = other.history_fd_;
    history_base_ = other.history_base_;
    history_size_ = other.history_size_;

    index_fd_ = other.index_fd_;
    index_base_ = other.index_base_;
    index_size_ = other.index_size_;

    simhash_fd_ = other.simhash_fd_;
    simhash_base_ = other.simhash_base_;
    simhash_size_ = other.simhash_size_;

    embed_fd_ = other.embed_fd_;
    embed_base_ = other.embed_base_;
    embed_size_ = other.embed_size_;

    blueprint_fd_ = other.blueprint_fd_;
    blueprint_base_ = other.blueprint_base_;
    blueprint_size_ = other.blueprint_size_;

    last_error_ = other.last_error_;

    other.is_open_ = false;
    other.history_fd_ = -1;
    other.history_base_ = nullptr;
    other.history_size_ = 0U;
    other.index_fd_ = -1;
    other.index_base_ = nullptr;
    other.index_size_ = 0U;
    other.simhash_fd_ = -1;
    other.simhash_base_ = nullptr;
    other.simhash_size_ = 0U;
    other.embed_fd_ = -1;
    other.embed_base_ = nullptr;
    other.embed_size_ = 0U;
    other.blueprint_fd_ = -1;
    other.blueprint_base_ = nullptr;
    other.blueprint_size_ = 0U;
}

void SparseMmapArena::set_error(ApocryphaStatus code, int32_t err, std::string_view msg) noexcept {
    last_error_ = ApocryphaError::make(code, err, msg);
}

ApocryphaStatus SparseMmapArena::open_or_create_file(
    std::string_view path,
    uint64_t required_size,
    int* out_fd,
    uint8_t** out_base,
    bool* out_created
) noexcept {
    const std::string path_str(path);
    const int fd = ::open(path_str.c_str(), O_RDWR | O_CREAT, 0644);
    if (fd < 0) {
        set_error(ApocryphaStatus::ERR_IO, errno, "open() failed for mmap backing file");
        return ApocryphaStatus::ERR_IO;
    }

    struct stat st{};
    if (::fstat(fd, &st) != 0) {
        const int saved_errno = errno;
        (void)::close(fd);
        set_error(ApocryphaStatus::ERR_IO, saved_errno, "fstat() failed for mmap backing file");
        return ApocryphaStatus::ERR_IO;
    }

    const bool created = (st.st_size == 0);
    const uint64_t current_size = st.st_size > 0 ? static_cast<uint64_t>(st.st_size) : 0U;
    uint64_t map_size = current_size;

    if (current_size < required_size) {
        if (::ftruncate(fd, static_cast<off_t>(required_size)) != 0) {
            const int saved_errno = errno;
            (void)::close(fd);
            set_error(ApocryphaStatus::ERR_IO, saved_errno, "ftruncate() sparse pre-allocation failed");
            return ApocryphaStatus::ERR_IO;
        }
        map_size = required_size;
    }

    void* mapped = ::mmap(nullptr, static_cast<size_t>(map_size), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (mapped == MAP_FAILED) {
        const int saved_errno = errno;
        (void)::close(fd);
        set_error(ApocryphaStatus::ERR_MMAP, saved_errno, "mmap(MAP_SHARED) failed");
        return ApocryphaStatus::ERR_MMAP;
    }

    *out_fd = fd;
    *out_base = static_cast<uint8_t*>(mapped);
    *out_created = created;
    return ApocryphaStatus::OK;
}

ApocryphaStatus SparseMmapArena::open(const ArenaConfig& config) noexcept {
    if (is_open_) {
        close();
    }

    if (config.workspace_dir.empty()) {
        set_error(ApocryphaStatus::ERR_INVALID_ARG, 0, "workspace_dir must not be empty");
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    const ApocryphaStatus dir_status = ensure_directory_recursive(config.workspace_dir);
    if (dir_status != ApocryphaStatus::OK) {
        set_error(dir_status, errno, "failed to create workspace directory");
        return dir_status;
    }

    const uint64_t hist_cap = config.history_capacity_bytes > 0U
        ? config.history_capacity_bytes
        : DEFAULT_HISTORY_ARENA_BYTES;
    const uint64_t bp_cap = config.blueprint_capacity_bytes > 0U
        ? config.blueprint_capacity_bytes
        : DEFAULT_BLUEPRINT_ARENA_BYTES;
    const uint32_t max_turns = config.max_turns > 0U
        ? config.max_turns
        : DEFAULT_MAX_TURNS;

    if (hist_cap < 4096U || bp_cap < 1024U) {
        set_error(ApocryphaStatus::ERR_INVALID_ARG, 0, "arena capacity too small");
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    const uint64_t idx_bytes = sizeof(IndexFileHeader) +
        static_cast<uint64_t>(max_turns) * sizeof(MessagePointer);
    const uint64_t sim_bytes = sizeof(SimhashFileHeader) +
        static_cast<uint64_t>(max_turns) * sizeof(SimHash256);

    workspace_dir_ = config.workspace_dir;

    bool hist_created = false;
    ApocryphaStatus status = open_or_create_file(
        join_path(workspace_dir_, HISTORY_FILENAME),
        hist_cap,
        &history_fd_,
        &history_base_,
        &hist_created
    );
    if (status != ApocryphaStatus::OK) {
        close();
        return status;
    }
    history_size_ = hist_cap;

    bool idx_created = false;
    status = open_or_create_file(
        join_path(workspace_dir_, INDEX_FILENAME),
        idx_bytes,
        &index_fd_,
        &index_base_,
        &idx_created
    );
    if (status != ApocryphaStatus::OK) {
        close();
        return status;
    }
    index_size_ = idx_bytes;

    bool sim_created = false;
    status = open_or_create_file(
        join_path(workspace_dir_, SIMHASH_FILENAME),
        sim_bytes,
        &simhash_fd_,
        &simhash_base_,
        &sim_created
    );
    if (status != ApocryphaStatus::OK) {
        close();
        return status;
    }
    simhash_size_ = sim_bytes;

    bool bp_created = false;
    status = open_or_create_file(
        join_path(workspace_dir_, BLUEPRINT_FILENAME),
        bp_cap,
        &blueprint_fd_,
        &blueprint_base_,
        &bp_created
    );
    if (status != ApocryphaStatus::OK) {
        close();
        return status;
    }
    blueprint_size_ = bp_cap;

    if (config.embedding_dim > 0U) {
        const uint64_t emb_bytes = sizeof(EmbeddingFileHeader) +
            static_cast<uint64_t>(max_turns) * static_cast<uint64_t>(config.embedding_dim) * sizeof(float);
        bool emb_created = false;
        status = open_or_create_file(
            join_path(workspace_dir_, EMBEDDING_FILENAME),
            emb_bytes,
            &embed_fd_,
            &embed_base_,
            &emb_created
        );
        if (status != ApocryphaStatus::OK) {
            close();
            return status;
        }
        embed_size_ = emb_bytes;

        auto* emb_hdr = reinterpret_cast<EmbeddingFileHeader*>(embed_base_);
        if (emb_created || emb_hdr->magic == 0U) {
            emb_hdr->magic = EMBED_MAGIC;
            emb_hdr->version = FORMAT_VERSION;
            emb_hdr->reserved = 0U;
            emb_hdr->embedding_dim = config.embedding_dim;
            emb_hdr->turn_count = 0U;
            emb_hdr->max_turns = max_turns;
            emb_hdr->reserved2 = 0U;
            emb_hdr->data_cursor = 0U;
        } else if (emb_hdr->magic != EMBED_MAGIC || emb_hdr->version != FORMAT_VERSION ||
                   emb_hdr->embedding_dim != config.embedding_dim) {
            set_error(ApocryphaStatus::ERR_CORRUPT_INDEX, 0, "history.emb header mismatch");
            close();
            return ApocryphaStatus::ERR_CORRUPT_INDEX;
        }
    }

    // Validate or initialize history.idx header
    auto* idx_hdr = reinterpret_cast<IndexFileHeader*>(index_base_);
    if (idx_created || idx_hdr->magic == 0U) {
        idx_hdr->magic = INDEX_MAGIC;
        idx_hdr->version = FORMAT_VERSION;
        idx_hdr->entry_size = static_cast<uint16_t>(sizeof(MessagePointer));
        idx_hdr->turn_count = 0U;
        idx_hdr->max_turns = max_turns;
        idx_hdr->history_cursor = 0U;
        idx_hdr->history_size = history_size_;
    } else if (idx_hdr->magic != INDEX_MAGIC || idx_hdr->version != FORMAT_VERSION ||
               idx_hdr->entry_size != sizeof(MessagePointer)) {
        set_error(ApocryphaStatus::ERR_CORRUPT_INDEX, 0, "history.idx header corrupt or incompatible");
        close();
        return ApocryphaStatus::ERR_CORRUPT_INDEX;
    }

    // Validate or initialize history.sim header
    auto* sim_hdr = reinterpret_cast<SimhashFileHeader*>(simhash_base_);
    if (sim_created || sim_hdr->magic == 0U) {
        std::memset(sim_hdr, 0, sizeof(SimhashFileHeader));
        sim_hdr->magic = SIMHASH_MAGIC;
        sim_hdr->version = FORMAT_VERSION;
        sim_hdr->entry_size = static_cast<uint16_t>(sizeof(SimHash256));
        sim_hdr->turn_count = idx_hdr->turn_count;
        sim_hdr->max_turns = max_turns;
    } else if (sim_hdr->magic != SIMHASH_MAGIC || sim_hdr->version != FORMAT_VERSION ||
               sim_hdr->entry_size != sizeof(SimHash256)) {
        set_error(ApocryphaStatus::ERR_CORRUPT_INDEX, 0, "history.sim header corrupt or incompatible");
        close();
        return ApocryphaStatus::ERR_CORRUPT_INDEX;
    }

    // Initialize blueprint.mmap header if fresh
    if (bp_created) {
        uint32_t magic = BLUEPRINT_MAGIC;
        uint32_t used = 0U;
        std::memcpy(blueprint_base_, &magic, sizeof(uint32_t));
        std::memcpy(blueprint_base_ + sizeof(uint32_t), &used, sizeof(uint32_t));
    }

    is_open_ = true;
    last_error_ = ApocryphaError{};
    return ApocryphaStatus::OK;
}

void SparseMmapArena::close() noexcept {
    unmap_and_close(&history_base_, &history_size_, &history_fd_);
    unmap_and_close(&index_base_, &index_size_, &index_fd_);
    unmap_and_close(&simhash_base_, &simhash_size_, &simhash_fd_);
    unmap_and_close(&embed_base_, &embed_size_, &embed_fd_);
    unmap_and_close(&blueprint_base_, &blueprint_size_, &blueprint_fd_);
    is_open_ = false;
}

uint32_t SparseMmapArena::turn_count() const noexcept {
    if (!is_open_ || index_base_ == nullptr) {
        return 0U;
    }
    const auto* hdr = reinterpret_cast<const IndexFileHeader*>(index_base_);
    return hdr->turn_count;
}

uint32_t SparseMmapArena::max_turns() const noexcept {
    if (!is_open_ || index_base_ == nullptr) {
        return 0U;
    }
    const auto* hdr = reinterpret_cast<const IndexFileHeader*>(index_base_);
    return hdr->max_turns;
}

uint32_t SparseMmapArena::embedding_dim() const noexcept {
    if (!is_open_ || embed_base_ == nullptr) {
        return 0U;
    }
    const auto* hdr = reinterpret_cast<const EmbeddingFileHeader*>(embed_base_);
    return hdr->embedding_dim;
}

uint64_t SparseMmapArena::history_used_bytes() const noexcept {
    if (!is_open_ || index_base_ == nullptr) {
        return 0U;
    }
    const auto* hdr = reinterpret_cast<const IndexFileHeader*>(index_base_);
    return hdr->history_cursor;
}

ApocryphaStatus SparseMmapArena::append_sealed_turn(
    const TurnAppendRequest& request,
    uint32_t* out_turn_index,
    MessagePointer* out_pointer
) noexcept {
    if (!is_open_) {
        set_error(ApocryphaStatus::ERR_STATE_INVALID, 0, "arena is not open");
        return ApocryphaStatus::ERR_STATE_INVALID;
    }

    auto* idx_hdr = reinterpret_cast<IndexFileHeader*>(index_base_);
    auto* sim_hdr = reinterpret_cast<SimhashFileHeader*>(simhash_base_);

    if (idx_hdr->turn_count >= idx_hdr->max_turns) {
        set_error(ApocryphaStatus::ERR_OUT_OF_SPACE, 0, "turn index capacity exhausted");
        return ApocryphaStatus::ERR_OUT_OF_SPACE;
    }

    const uint64_t payload_len = request.payload.size();
    const uint64_t aligned_cursor = align_up_8(idx_hdr->history_cursor);
    const uint64_t record_bytes = sizeof(TurnRecordHeader) + payload_len;

    if (aligned_cursor > history_size_ || record_bytes > (history_size_ - aligned_cursor)) {
        set_error(ApocryphaStatus::ERR_OUT_OF_SPACE, 0, "history.mmap sparse arena full");
        return ApocryphaStatus::ERR_OUT_OF_SPACE;
    }

    if (payload_len > UINT32_MAX) {
        set_error(ApocryphaStatus::ERR_LIMIT_EXCEEDED, 0, "turn payload exceeds uint32_t length");
        return ApocryphaStatus::ERR_LIMIT_EXCEEDED;
    }

    const uint32_t turn_idx = idx_hdr->turn_count;
    const uint32_t ts = request.timestamp_sec > 0U ? request.timestamp_sec : current_unix_seconds();
    const uint32_t tokens = request.token_count > 0U ? request.token_count : estimate_token_count(request.payload);
    uint8_t flags = request.flags;

    // Optional dense embedding write into history.emb
    bool wrote_embedding = false;
    if (!request.embedding.empty() && embed_base_ != nullptr) {
        auto* emb_hdr = reinterpret_cast<EmbeddingFileHeader*>(embed_base_);
        if (request.embedding.size() == emb_hdr->embedding_dim) {
            float* dst = reinterpret_cast<float*>(embed_base_ + sizeof(EmbeddingFileHeader)) +
                         static_cast<size_t>(turn_idx) * static_cast<size_t>(emb_hdr->embedding_dim);
            std::memcpy(dst, request.embedding.data(), request.embedding.size() * sizeof(float));
            emb_hdr->turn_count = turn_idx + 1U;
            emb_hdr->data_cursor = static_cast<uint64_t>(turn_idx + 1U) * emb_hdr->embedding_dim;
            flags = static_cast<uint8_t>(flags | TURN_FLAG_HAS_EMBEDDING);
            wrote_embedding = true;
        } else {
            set_error(ApocryphaStatus::ERR_INVALID_ARG, 0, "embedding dimension mismatch");
            return ApocryphaStatus::ERR_INVALID_ARG;
        }
    }
    (void)wrote_embedding;

    // Compute or copy 256-bit SimHash into contiguous history.sim sidecar
    SimHash256 hash{};
    if (request.simhash != nullptr) {
        hash = *request.simhash;
    } else {
        const ApocryphaStatus sh_status = NeonSimhashScanner::compute_simhash(request.payload, &hash);
        if (sh_status != ApocryphaStatus::OK) {
            return sh_status;
        }
    }

    auto* sim_table = reinterpret_cast<SimHash256*>(simhash_base_ + sizeof(SimhashFileHeader));
    sim_table[turn_idx] = hash;
    sim_hdr->turn_count = turn_idx + 1U;

    // Write TurnRecordHeader + raw UTF-8 payload into history.mmap
    TurnRecordHeader rec{};
    rec.magic = HISTORY_MAGIC;
    rec.version = FORMAT_VERSION;
    rec.role = static_cast<uint8_t>(request.role);
    rec.flags = flags;
    rec.turn_id = turn_idx;
    rec.timestamp_sec = ts;
    rec.token_count = tokens;
    rec.payload_length = static_cast<uint32_t>(payload_len);
    rec.payload_crc32 = payload_len > 0U
        ? compute_crc32(reinterpret_cast<const uint8_t*>(request.payload.data()), static_cast<size_t>(payload_len))
        : 0U;
    rec.reserved = 0U;

    uint8_t* record_ptr = history_base_ + aligned_cursor;
    std::memcpy(record_ptr, &rec, sizeof(TurnRecordHeader));
    const uint64_t payload_offset = aligned_cursor + sizeof(TurnRecordHeader);
    if (payload_len > 0U) {
        std::memcpy(history_base_ + payload_offset, request.payload.data(), static_cast<size_t>(payload_len));
    }

    // Populate packed 26-byte MessagePointer in history.idx
    MessagePointer ptr{};
    ptr.byte_offset = payload_offset;
    ptr.byte_length = static_cast<uint32_t>(payload_len);
    ptr.turn_id = turn_idx;
    ptr.token_count = tokens;
    ptr.timestamp_sec = ts;
    ptr.role = static_cast<uint8_t>(request.role);
    ptr.flags = flags;

    auto* ptr_table = reinterpret_cast<MessagePointer*>(index_base_ + sizeof(IndexFileHeader));
    std::memcpy(&ptr_table[turn_idx], &ptr, sizeof(MessagePointer));

    idx_hdr->history_cursor = aligned_cursor + record_bytes;
    idx_hdr->turn_count = turn_idx + 1U;

    if (out_turn_index != nullptr) {
        *out_turn_index = turn_idx;
    }
    if (out_pointer != nullptr) {
        *out_pointer = ptr;
    }

    return ApocryphaStatus::OK;
}

ApocryphaStatus SparseMmapArena::get_pointer(
    uint32_t turn_index,
    MessagePointer* out_pointer
) const noexcept {
    if (!is_open_ || out_pointer == nullptr) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }
    const auto* idx_hdr = reinterpret_cast<const IndexFileHeader*>(index_base_);
    if (turn_index >= idx_hdr->turn_count) {
        return ApocryphaStatus::ERR_NOT_FOUND;
    }
    const auto* ptr_table = reinterpret_cast<const MessagePointer*>(index_base_ + sizeof(IndexFileHeader));
    std::memcpy(out_pointer, &ptr_table[turn_index], sizeof(MessagePointer));
    return ApocryphaStatus::OK;
}

ApocryphaStatus SparseMmapArena::get_turn_view(
    uint32_t turn_index,
    std::string_view* out_view
) const noexcept {
    if (!is_open_ || out_view == nullptr) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    MessagePointer ptr{};
    const ApocryphaStatus status = get_pointer(turn_index, &ptr);
    if (status != ApocryphaStatus::OK) {
        return status;
    }

    if (ptr.byte_offset > history_size_ || ptr.byte_length > (history_size_ - ptr.byte_offset)) {
        return ApocryphaStatus::ERR_CORRUPT_INDEX;
    }

    const char* data = reinterpret_cast<const char*>(history_base_ + ptr.byte_offset);
    *out_view = std::string_view(data, ptr.byte_length);
    return ApocryphaStatus::OK;
}

bool SparseMmapArena::is_turn_quarantined(uint32_t turn_index) const noexcept {
    MessagePointer ptr{};
    if (get_pointer(turn_index, &ptr) != ApocryphaStatus::OK) {
        return false;
    }
    return (ptr.flags & TURN_FLAG_NOISE_QUARANTINED) != 0U;
}

ApocryphaStatus SparseMmapArena::get_turn_view_for_agent(
    uint32_t turn_index,
    std::string_view* out_view
) const noexcept {
    if (!is_open_ || out_view == nullptr) {
        return ApocryphaStatus::ERR_INVALID_ARG;
    }

    MessagePointer ptr{};
    const ApocryphaStatus status = get_pointer(turn_index, &ptr);
    if (status != ApocryphaStatus::OK) {
        return status;
    }

    if ((ptr.flags & TURN_FLAG_NOISE_QUARANTINED) != 0U) {
        return ApocryphaStatus::ERR_NOT_FOUND;
    }

    if (ptr.byte_offset > history_size_ || ptr.byte_length > (history_size_ - ptr.byte_offset)) {
        return ApocryphaStatus::ERR_CORRUPT_INDEX;
    }

    const char* data = reinterpret_cast<const char*>(history_base_ + ptr.byte_offset);
    *out_view = std::string_view(data, ptr.byte_length);
    return ApocryphaStatus::OK;
}

const MessagePointer* SparseMmapArena::pointers_data() const noexcept {
    if (!is_open_ || index_base_ == nullptr) {
        return nullptr;
    }
    return reinterpret_cast<const MessagePointer*>(index_base_ + sizeof(IndexFileHeader));
}

std::span<const MessagePointer> SparseMmapArena::pointers() const noexcept {
    if (!is_open_ || index_base_ == nullptr) {
        return {};
    }
    const auto* hdr = reinterpret_cast<const IndexFileHeader*>(index_base_);
    const auto* data = reinterpret_cast<const MessagePointer*>(index_base_ + sizeof(IndexFileHeader));
    return std::span<const MessagePointer>(data, hdr->turn_count);
}

const SimHash256* SparseMmapArena::get_simhash(uint32_t turn_index) const noexcept {
    if (!is_open_ || simhash_base_ == nullptr) {
        return nullptr;
    }
    const auto* hdr = reinterpret_cast<const SimhashFileHeader*>(simhash_base_);
    if (turn_index >= hdr->turn_count) {
        return nullptr;
    }
    const auto* table = reinterpret_cast<const SimHash256*>(simhash_base_ + sizeof(SimhashFileHeader));
    return &table[turn_index];
}

std::span<const SimHash256> SparseMmapArena::simhashes() const noexcept {
    if (!is_open_ || simhash_base_ == nullptr) {
        return {};
    }
    const auto* hdr = reinterpret_cast<const SimhashFileHeader*>(simhash_base_);
    const auto* table = reinterpret_cast<const SimHash256*>(simhash_base_ + sizeof(SimhashFileHeader));
    return std::span<const SimHash256>(table, hdr->turn_count);
}

std::span<const float> SparseMmapArena::get_embedding(uint32_t turn_index) const noexcept {
    if (!is_open_ || embed_base_ == nullptr) {
        return {};
    }
    const auto* hdr = reinterpret_cast<const EmbeddingFileHeader*>(embed_base_);
    if (turn_index >= hdr->max_turns || hdr->embedding_dim == 0U) {
        return {};
    }
    MessagePointer ptr{};
    if (get_pointer(turn_index, &ptr) != ApocryphaStatus::OK ||
        (ptr.flags & TURN_FLAG_HAS_EMBEDDING) == 0U) {
        return {};
    }
    const float* data = reinterpret_cast<const float*>(embed_base_ + sizeof(EmbeddingFileHeader)) +
                        static_cast<size_t>(turn_index) * static_cast<size_t>(hdr->embedding_dim);
    return std::span<const float>(data, hdr->embedding_dim);
}

size_t SparseMmapArena::blueprint_used_bytes() const noexcept {
    if (!is_open_ || blueprint_base_ == nullptr || blueprint_size_ < BLUEPRINT_HEADER_BYTES) {
        return 0U;
    }
    uint32_t magic = 0U;
    uint32_t used = 0U;
    std::memcpy(&magic, blueprint_base_, sizeof(uint32_t));
    std::memcpy(&used, blueprint_base_ + sizeof(uint32_t), sizeof(uint32_t));
    if (magic != BLUEPRINT_MAGIC) {
        return 0U;
    }
    const size_t max_payload = static_cast<size_t>(blueprint_size_) - BLUEPRINT_HEADER_BYTES;
    return used <= max_payload ? static_cast<size_t>(used) : 0U;
}

std::string_view SparseMmapArena::blueprint_view() const noexcept {
    const size_t used = blueprint_used_bytes();
    if (used == 0U || blueprint_base_ == nullptr) {
        return {};
    }
    const char* ptr = reinterpret_cast<const char*>(blueprint_base_ + BLUEPRINT_HEADER_BYTES);
    return std::string_view(ptr, used);
}

ApocryphaStatus SparseMmapArena::write_blueprint(std::string_view content) noexcept {
    if (!is_open_ || blueprint_base_ == nullptr || blueprint_size_ < BLUEPRINT_HEADER_BYTES) {
        set_error(ApocryphaStatus::ERR_STATE_INVALID, 0, "blueprint arena not open");
        return ApocryphaStatus::ERR_STATE_INVALID;
    }

    const size_t max_payload = static_cast<size_t>(blueprint_size_) - BLUEPRINT_HEADER_BYTES;
    if (content.size() > max_payload) {
        set_error(ApocryphaStatus::ERR_OUT_OF_SPACE, 0, "blueprint exceeds Page 0 capacity");
        return ApocryphaStatus::ERR_OUT_OF_SPACE;
    }

    const uint32_t magic = BLUEPRINT_MAGIC;
    const uint32_t used = static_cast<uint32_t>(content.size());
    std::memcpy(blueprint_base_, &magic, sizeof(uint32_t));
    std::memcpy(blueprint_base_ + sizeof(uint32_t), &used, sizeof(uint32_t));
    if (!content.empty()) {
        std::memcpy(blueprint_base_ + BLUEPRINT_HEADER_BYTES, content.data(), content.size());
    }
    return ApocryphaStatus::OK;
}

ApocryphaStatus SparseMmapArena::sync_all(bool async) noexcept {
    if (!is_open_) {
        return ApocryphaStatus::ERR_STATE_INVALID;
    }

    const int flags = async ? MS_ASYNC : MS_SYNC;
    bool ok = true;

    const uint64_t hist_used = align_up_8(history_used_bytes());
    if (history_base_ != nullptr && hist_used > 0U) {
        const size_t len = hist_used <= history_size_ ? static_cast<size_t>(hist_used) : static_cast<size_t>(history_size_);
        if (::msync(history_base_, len, flags) != 0) {
            ok = false;
        }
    }
    if (index_base_ != nullptr && index_size_ > 0U) {
        if (::msync(index_base_, static_cast<size_t>(index_size_), flags) != 0) {
            ok = false;
        }
    }
    if (simhash_base_ != nullptr && simhash_size_ > 0U) {
        if (::msync(simhash_base_, static_cast<size_t>(simhash_size_), flags) != 0) {
            ok = false;
        }
    }
    if (embed_base_ != nullptr && embed_size_ > 0U) {
        if (::msync(embed_base_, static_cast<size_t>(embed_size_), flags) != 0) {
            ok = false;
        }
    }
    if (blueprint_base_ != nullptr && blueprint_size_ > 0U) {
        if (::msync(blueprint_base_, static_cast<size_t>(blueprint_size_), flags) != 0) {
            ok = false;
        }
    }

    if (!ok) {
        set_error(ApocryphaStatus::ERR_IO, errno, "msync() failed for one or more arena files");
        return ApocryphaStatus::ERR_IO;
    }
    return ApocryphaStatus::OK;
}

} // namespace apocrypha
