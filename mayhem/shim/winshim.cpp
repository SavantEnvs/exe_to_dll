// POSIX implementations of the few Win32 APIs exe_to_dll + libpeconv call (see windows.h here).
// VirtualAlloc is backed by calloc so ASan sees the exact bounds of every mapped PE image.
#include <windows.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
struct ShimFile {
    int fd;
};
struct ShimMapping {
    ShimFile *file;
};
} // namespace

extern "C" {

// Largest region VirtualAlloc grants. Windows reserves/commits lazily, so a huge SizeOfImage
// is no defect there; a process short of address space (e.g. 32-bit, 2 GiB user space) just
// gets NULL. We fail the same way above this cap instead of turning an input-controlled
// SizeOfImage into a calloc that libFuzzer reports as out-of-memory: the pipeline keeps up to
// three image-sized buffers live (PeHandler's copy, pe_virtual_to_raw's rebuffer and output)
// and touches two of them, so 256 MiB keeps it well under libFuzzer's 2 GiB RSS limit.
// Every libpeconv / PeHandler caller checks for NULL.
static const SIZE_T kShimVirtualAllocMax = (SIZE_T)256 << 20; // 256 MiB

LPVOID VirtualAlloc(LPVOID, SIZE_T dwSize, DWORD, DWORD)
{
    // A requested base address cannot be honoured; callers fall back gracefully on nullptr.
    if (!dwSize || dwSize > kShimVirtualAllocMax) return nullptr;
    return calloc(1, dwSize);
}

BOOL VirtualFree(LPVOID lpAddress, SIZE_T, DWORD)
{
    free(lpAddress);
    return TRUE;
}

SIZE_T VirtualQuery(LPCVOID lpAddress, PMEMORY_BASIC_INFORMATION mbi, SIZE_T dwLength)
{
    // Every pointer the pipeline passes here comes from its own buffers: report it readable.
    if (!mbi || dwLength < sizeof(*mbi)) return 0;
    memset(mbi, 0, sizeof(*mbi));
    mbi->BaseAddress = const_cast<LPVOID>(lpAddress);
    mbi->AllocationBase = mbi->BaseAddress;
    mbi->RegionSize = (SIZE_T)-1 / 2;
    mbi->State = MEM_COMMIT;
    mbi->Protect = PAGE_READWRITE;
    mbi->AllocationProtect = PAGE_READWRITE;
    mbi->Type = MEM_PRIVATE;
    return sizeof(*mbi);
}

BOOL VirtualProtect(LPVOID, SIZE_T, DWORD, PDWORD old)
{
    if (old) *old = PAGE_READWRITE;
    return TRUE;
}

BOOL IsBadReadPtr(const void *lp, UINT_PTR)
{
    return lp == nullptr;
}

HANDLE CreateFileA(LPCSTR name, DWORD access, DWORD, LPVOID, DWORD disposition, DWORD, HANDLE)
{
    if (!name) return INVALID_HANDLE_VALUE;
    int flags = (access & GENERIC_WRITE) ? ((access & GENERIC_READ) ? O_RDWR : O_WRONLY) : O_RDONLY;
    if (disposition == CREATE_ALWAYS) flags |= O_CREAT | O_TRUNC;
    int fd = open(name, flags | O_CLOEXEC, 0644);
    if (fd < 0) return INVALID_HANDLE_VALUE;
    ShimFile *f = new ShimFile{fd};
    return f;
}

HANDLE CreateFileMappingA(HANDLE file, LPVOID, DWORD, DWORD, DWORD, LPCSTR)
{
    if (!file || file == INVALID_HANDLE_VALUE) return nullptr;
    // tag mappings by allocating a distinct object; CloseHandle tells them apart by registry below
    ShimMapping *m = new ShimMapping{static_cast<ShimFile *>(file)};
    return reinterpret_cast<HANDLE>(reinterpret_cast<uintptr_t>(m) | 1);
}

static bool is_mapping(HANDLE h)
{
    return (reinterpret_cast<uintptr_t>(h) & 1) != 0;
}

static ShimMapping *as_mapping(HANDLE h)
{
    return reinterpret_cast<ShimMapping *>(reinterpret_cast<uintptr_t>(h) & ~uintptr_t(1));
}

LPVOID MapViewOfFile(HANDLE mapping, DWORD, DWORD, DWORD, SIZE_T)
{
    if (!mapping || !is_mapping(mapping)) return nullptr;
    ShimFile *f = as_mapping(mapping)->file;
    struct stat st;
    if (fstat(f->fd, &st) != 0 || st.st_size <= 0) return nullptr; // Windows refuses empty mappings
    size_t size = (size_t)st.st_size;
    BYTE *buf = (BYTE *)malloc(size);
    if (!buf) return nullptr;
    size_t got = 0;
    while (got < size) {
        ssize_t r = pread(f->fd, buf + got, size - got, (off_t)got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    if (got != size) {
        free(buf);
        return nullptr;
    }
    return buf;
}

BOOL UnmapViewOfFile(LPCVOID base)
{
    free(const_cast<LPVOID>(base));
    return TRUE;
}

DWORD GetFileSize(HANDLE file, LPDWORD high)
{
    if (!file || file == INVALID_HANDLE_VALUE || is_mapping(file)) return 0xFFFFFFFFu;
    struct stat st;
    if (fstat(static_cast<ShimFile *>(file)->fd, &st) != 0) return 0xFFFFFFFFu;
    if (high) *high = (DWORD)((uint64_t)st.st_size >> 32);
    return (DWORD)st.st_size;
}

BOOL ReadFile(HANDLE file, LPVOID buf, DWORD toRead, LPDWORD read, LPVOID)
{
    if (!file || file == INVALID_HANDLE_VALUE || is_mapping(file)) return FALSE;
    ssize_t r = ::read(static_cast<ShimFile *>(file)->fd, buf, toRead);
    if (r < 0) return FALSE;
    if (read) *read = (DWORD)r;
    return TRUE;
}

BOOL WriteFile(HANDLE file, LPCVOID buf, DWORD toWrite, LPDWORD written, LPVOID)
{
    if (!file || file == INVALID_HANDLE_VALUE || is_mapping(file)) return FALSE;
    size_t done = 0;
    while (done < toWrite) {
        ssize_t r = ::write(static_cast<ShimFile *>(file)->fd, (const BYTE *)buf + done, toWrite - done);
        if (r <= 0) return FALSE;
        done += (size_t)r;
    }
    if (written) *written = (DWORD)done;
    return TRUE;
}

BOOL CloseHandle(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) return FALSE;
    if (is_mapping(h)) {
        delete as_mapping(h);
        return TRUE;
    }
    ShimFile *f = static_cast<ShimFile *>(h);
    close(f->fd);
    delete f;
    return TRUE;
}

// No Windows system DLLs on Linux: callers treat NULL as "unavailable".
HMODULE LoadLibraryA(LPCSTR) { return nullptr; }
HMODULE GetModuleHandleA(LPCSTR) { return nullptr; }
FARPROC GetProcAddress(HMODULE, LPCSTR) { return nullptr; }
DWORD GetLastError(void) { return 0; }
HANDLE GetCurrentProcess(void) { return (HANDLE)(intptr_t)-1; }

} // extern "C"
