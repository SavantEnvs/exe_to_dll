// libFuzzer harness for the exe_to_dll CLI pipeline (exe_to_dll/main.cpp), on an untrusted PE file.
//
// It runs the same steps as main(input_exe, output_dll): PeHandler loads and maps the PE with libpeconv,
// checks it is not already a DLL and has a valid relocation table, flips IMAGE_FILE_DLL, patches the
// entry point (stub search in executable sections / code cave), appends an export table, unmaps the
// image back to a raw file and writes it. PeHandler only takes a path, so the input goes through a
// scratch file in a private directory under $TMPDIR; the output file is overwritten per input.
#include <windows.h>

#include <peconv.h>
#include "pe_handler.h"

#include <new>
#include <string>
#include <unistd.h>

static std::string g_in_path;
static std::string g_out_path;

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    const char *tmp = getenv("TMPDIR");
    std::string tmpl = std::string((tmp && *tmp) ? tmp : "/tmp") + "/exe_to_dll-XXXXXX";
    char *dir = mkdtemp(&tmpl[0]);
    if (!dir) abort();
    g_in_path = std::string(dir) + "/input.exe";
    g_out_path = std::string(dir) + "/output.dll";
    return 0;
}

static bool write_input(const uint8_t *data, size_t size)
{
    FILE *f = fopen(g_in_path.c_str(), "wb");
    if (!f) return false;
    bool ok = fwrite(data, 1, size, f) == size;
    return (fclose(f) == 0) && ok;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (g_in_path.empty()) LLVMFuzzerInitialize(nullptr, nullptr);
    if (!write_input(data, size)) abort();
    unlink(g_out_path.c_str());

    // PeHandler's constructor returns early without initialising its members when the file is not a
    // loadable PE (pe_handler.h). main() keeps the object on the stack, where those members hold
    // whatever was there; here they start zeroed, so every input sees the same object state and a
    // rejected file takes the "not a PE" path (null pe_ptr) the rest of PeHandler checks for.
    alignas(PeHandler) unsigned char storage[sizeof(PeHandler)];
    memset(storage, 0, sizeof(storage));
    PeHandler *hndl = new (storage) PeHandler(g_in_path.c_str());

    if (!hndl->isDll() && hndl->isConvertable()) {
        hndl->setExe();
        if (hndl->exeToDllPatch()) {
            hndl->savePe(g_out_path.c_str());
        }
    }
    hndl->~PeHandler();
    return 0;
}
