// SPDX-License-Identifier: MIT
#include "pe_print.h"
#include "pe_parser.h"

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <string>

static bool g_color = false;

static const char* C_RST() { return g_color ? "\x1b[0m" : ""; }
static const char* C_BOLD() { return g_color ? "\x1b[1m" : ""; }
static const char* C_DIM() { return g_color ? "\x1b[90m" : ""; }
static const char* C_CYAN() { return g_color ? "\x1b[36m" : ""; }
static const char* C_YEL() { return g_color ? "\x1b[33m" : ""; }
static const char* C_GRN() { return g_color ? "\x1b[32m" : ""; }
static const char* C_RED() { return g_color ? "\x1b[31m" : ""; }

void init_console_colors(bool force_off) {
    g_color = false;
    if (force_off) return;

    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!h || h == INVALID_HANDLE_VALUE) return;

    DWORD mode = 0;
    if (!GetConsoleMode(h, &mode)) return; // redirect to pipe/file

    if (SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING))
        g_color = true;
}

static void print_banner(const char* title) {
    printf("\n%s%s=== %s ===%s\n", C_BOLD(), C_CYAN(), title, C_RST());
}

static bool has_repro_debug(const PeFile& pe) {
    for (size_t i = 0; i < pe.debug.size(); i++) {
        if (pe.debug[i].type == IMAGE_DEBUG_TYPE_REPRO)
            return true;
    }
    return false;
}

static void fmt_timestamp(uint32_t ts, char* buf, size_t sz, bool is_repro = false) {
    if (ts == 0) {
        snprintf(buf, sz, "0x00000000 (not set)");
        return;
    }

    time_t t = (time_t)ts;
    struct tm g = {};
    if (gmtime_s(&g, &t) == 0) {
        snprintf(buf, sz, "0x%08X (%02d.%02d.%04d %02d:%02d:%02d UTC)%s",
                 ts,
                 g.tm_mday, g.tm_mon + 1, g.tm_year + 1900,
                 g.tm_hour, g.tm_min, g.tm_sec,
                 is_repro ? " [repro hash]" : "");
    } else {
        snprintf(buf, sz, "0x%08X (invalid date)", ts);
    }
}

static void fmt_size(uint64_t bytes, char* buf, size_t sz) {
    if (bytes >= 1024ULL * 1024 * 1024)
        snprintf(buf, sz, "%llu bytes (%.2f GB)", (unsigned long long)bytes, (double)bytes / (1024.0 * 1024.0 * 1024.0));
    else if (bytes >= 1024ULL * 1024)
        snprintf(buf, sz, "%llu bytes (%.2f MB)", (unsigned long long)bytes, (double)bytes / (1024.0 * 1024.0));
    else if (bytes >= 1024ULL)
        snprintf(buf, sz, "%llu bytes (%.2f KB)", (unsigned long long)bytes, (double)bytes / 1024.0);
    else
        snprintf(buf, sz, "%llu bytes", (unsigned long long)bytes);
}

static const char* machine_name(uint16_t m) {
    switch (m) {
    case IMAGE_FILE_MACHINE_I386:      return "x86 (i386)";
    case IMAGE_FILE_MACHINE_AMD64:     return "x64 (AMD64)";
    case IMAGE_FILE_MACHINE_IA64:      return "IA64 (Itanium)";
    case IMAGE_FILE_MACHINE_ARM:       return "ARM";
    case IMAGE_FILE_MACHINE_ARMNT:     return "ARM Thumb-2";
    case IMAGE_FILE_MACHINE_ARM64:     return "ARM64";
    case 0x5032:                       return "RISC-V 32";
    case 0x5064:                       return "RISC-V 64";
    case 0x0EBC:                       return "EFI Byte Code";
    default:                           return "Unknown";
    }
}

static const char* subsystem_name(uint16_t s) {
    switch (s) {
    case IMAGE_SUBSYSTEM_UNKNOWN:                  return "Unknown";
    case IMAGE_SUBSYSTEM_NATIVE:                   return "Native (Driver)";
    case IMAGE_SUBSYSTEM_WINDOWS_GUI:              return "Windows GUI";
    case IMAGE_SUBSYSTEM_WINDOWS_CUI:              return "Windows CUI (Console)";
    case IMAGE_SUBSYSTEM_OS2_CUI:                  return "OS/2 CUI";
    case IMAGE_SUBSYSTEM_POSIX_CUI:                return "POSIX CUI";
    case IMAGE_SUBSYSTEM_WINDOWS_CE_GUI:           return "Windows CE GUI";
    case IMAGE_SUBSYSTEM_EFI_APPLICATION:          return "EFI Application";
    case IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER:  return "EFI Boot Service Driver";
    case IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER:       return "EFI Runtime Driver";
    case IMAGE_SUBSYSTEM_EFI_ROM:                  return "EFI ROM";
    case IMAGE_SUBSYSTEM_XBOX:                     return "Xbox";
    case IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION: return "Windows Boot Application";
    default:                                       return "Other";
    }
}

static std::string file_chars_str(uint16_t c) {
    struct Flag { uint16_t bit; const char* name; };
    static const Flag flags[] = {
        { IMAGE_FILE_RELOCS_STRIPPED,         "RELOCS_STRIPPED" },
        { IMAGE_FILE_EXECUTABLE_IMAGE,        "EXECUTABLE_IMAGE" },
        { IMAGE_FILE_LINE_NUMS_STRIPPED,      "LINE_NUMS_STRIPPED" },
        { IMAGE_FILE_LOCAL_SYMS_STRIPPED,     "LOCAL_SYMS_STRIPPED" },
        { IMAGE_FILE_LARGE_ADDRESS_AWARE,     "LARGE_ADDRESS_AWARE" },
        { IMAGE_FILE_32BIT_MACHINE,           "32BIT_MACHINE" },
        { IMAGE_FILE_DEBUG_STRIPPED,          "DEBUG_STRIPPED" },
        { IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP, "REMOVABLE_RUN_FROM_SWAP" },
        { IMAGE_FILE_NET_RUN_FROM_SWAP,       "NET_RUN_FROM_SWAP" },
        { IMAGE_FILE_SYSTEM,                  "SYSTEM" },
        { IMAGE_FILE_DLL,                     "DLL" },
        { IMAGE_FILE_UP_SYSTEM_ONLY,          "UP_SYSTEM_ONLY" },
    };
    std::string out;
    for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); i++) {
        if (c & flags[i].bit) {
            if (!out.empty()) out += " | ";
            out += flags[i].name;
        }
    }
    return out.empty() ? "none" : out;
}

static std::string dll_chars_str(uint16_t c) {
    struct Flag { uint16_t bit; const char* name; };
    static const Flag flags[] = {
        { IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA,       "HIGH_ENTROPY_VA" },
        { IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE,          "ASLR" },
        { IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY,       "FORCE_INTEGRITY" },
        { IMAGE_DLLCHARACTERISTICS_NX_COMPAT,             "DEP/NX" },
        { IMAGE_DLLCHARACTERISTICS_NO_ISOLATION,          "NO_ISOLATION" },
        { IMAGE_DLLCHARACTERISTICS_NO_SEH,                "NO_SEH" },
        { IMAGE_DLLCHARACTERISTICS_NO_BIND,               "NO_BIND" },
        { IMAGE_DLLCHARACTERISTICS_APPCONTAINER,          "APPCONTAINER" },
        { IMAGE_DLLCHARACTERISTICS_WDM_DRIVER,            "WDM_DRIVER" },
        { IMAGE_DLLCHARACTERISTICS_GUARD_CF,              "GUARD_CF" },
        { IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE, "TS_AWARE" },
    };
    std::string out;
    for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); i++) {
        if (c & flags[i].bit) {
            if (!out.empty()) out += " | ";
            out += flags[i].name;
        }
    }
    return out.empty() ? "none" : out;
}

static const char* dir_name(uint32_t idx) {
    static const char* names[] = {
        "Export",
        "Import",
        "Resource",
        "Exception",
        "Security",
        "BaseReloc",
        "Debug",
        "Architecture",
        "GlobalPtr",
        "TLS",
        "LoadConfig",
        "BoundImport",
        "IAT",
        "DelayImport",
        "CLR (.NET)",
        "Reserved"
    };
    if (idx < 16) return names[idx];
    return "Unknown";
}

static const char* debug_type_name(uint32_t t) {
    switch (t) {
    case IMAGE_DEBUG_TYPE_UNKNOWN:       return "Unknown";
    case IMAGE_DEBUG_TYPE_COFF:          return "COFF";
    case IMAGE_DEBUG_TYPE_CODEVIEW:      return "CodeView";
    case IMAGE_DEBUG_TYPE_FPO:           return "FPO";
    case IMAGE_DEBUG_TYPE_MISC:          return "Misc";
    case IMAGE_DEBUG_TYPE_EXCEPTION:     return "Exception";
    case IMAGE_DEBUG_TYPE_FIXUP:         return "Fixup";
    case IMAGE_DEBUG_TYPE_BORLAND:       return "Borland";
    case IMAGE_DEBUG_TYPE_CLSID:         return "CLSID";
    case IMAGE_DEBUG_TYPE_VC_FEATURE:    return "VCFeature";
    case IMAGE_DEBUG_TYPE_POGO:          return "POGO";
    case IMAGE_DEBUG_TYPE_ILTCG:         return "ILTCG";
    case IMAGE_DEBUG_TYPE_MPX:           return "MPX";
    case IMAGE_DEBUG_TYPE_REPRO:         return "Repro";
    case IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS: return "ExDllCharacteristics";
    default:                             return "Other";
    }
}

static const char* rich_prod_name(uint16_t id) {
    switch (id) {
    case 0:   return "Unknown";
    case 1:   return "Import0";
    case 4:   return "Linker";
    case 6:   return "Cvtres";
    case 10:  return "C Compiler";
    case 11:  return "C++ Compiler";
    case 14:  return "MASM";
    case 147: return "MASM";
    case 255: return "Resource (Cvtres)";
    case 256: return "Export";
    case 257: return "Implib";
    case 258: return "Linker";
    case 259: return "MASM";
    case 260: return "UTC C";
    case 261: return "UTC C++";
    case 262: return "UTC C (LTCG)";
    case 263: return "UTC C++ (LTCG)";
    case 264: return "UTC LTCG MSIL";
    case 265: return "AliasObj";
    case 266: return "Cvtpgd";
    default:  return "MSVC Tool";
    }
}

static const char* res_type_name(uint32_t id) {
    switch (id) {
    case 1:  return "RT_CURSOR";
    case 2:  return "RT_BITMAP";
    case 3:  return "RT_ICON";
    case 4:  return "RT_MENU";
    case 5:  return "RT_DIALOG";
    case 6:  return "RT_STRING";
    case 7:  return "RT_FONTDIR";
    case 8:  return "RT_FONT";
    case 9:  return "RT_ACCELERATOR";
    case 10: return "RT_RCDATA";
    case 11: return "RT_MESSAGETABLE";
    case 12: return "RT_GROUP_CURSOR";
    case 14: return "RT_GROUP_ICON";
    case 16: return "RT_VERSION";
    case 17: return "RT_DLGINCLUDE";
    case 19: return "RT_PLUGPLAY";
    case 20: return "RT_VXD";
    case 21: return "RT_ANICURSOR";
    case 22: return "RT_ANIICON";
    case 23: return "RT_HTML";
    case 24: return "RT_MANIFEST";
    default: return nullptr;
    }
}

static const char* cert_type_name(uint16_t t) {
    switch (t) {
    case 1:  return "X.509";
    case 2:  return "PKCS#7 SignedData";
    case 3:  return "Reserved";
    case 4:  return "TS Stack Signed";
    default: return "Unknown";
    }
}

static void print_overview(const PeFile& pe) {
    char szbuf[64], tsbuf[96];
    fmt_size(pe.size, szbuf, sizeof(szbuf));
    fmt_timestamp(pe.fh.TimeDateStamp, tsbuf, sizeof(tsbuf), has_repro_debug(pe));

    print_banner("FILE OVERVIEW");
    printf("  Path        : %s%s%s\n", C_BOLD(), pe.path.c_str(), C_RST());
    printf("  Size        : %s\n", szbuf);
    printf("  Format      : %s (%s)\n", pe.is_64 ? "PE32+ (64-bit)" : (pe.is_rom ? "ROM" : "PE32 (32-bit)"),
           get_file_type_str(pe));
    printf("  Machine     : 0x%04X (%s)\n", pe.fh.Machine, machine_name(pe.fh.Machine));
    printf("  Timestamp   : %s\n", tsbuf);
    if (pe.clr.present)
        printf("  Managed     : %sYes (.NET CLR %u.%u)%s\n", C_YEL(), pe.clr.major_rt, pe.clr.minor_rt, C_RST());
    if (pe.resources.has_version) {
        printf("  FileVersion : %u.%u.%u.%u (Product: %u.%u.%u.%u)\n",
               pe.resources.file_ver[0], pe.resources.file_ver[1],
               pe.resources.file_ver[2], pe.resources.file_ver[3],
               pe.resources.prod_ver[0], pe.resources.prod_ver[1],
               pe.resources.prod_ver[2], pe.resources.prod_ver[3]);
    }
    if (pe.overlay_size > 0) {
        char ovbuf[64];
        fmt_size(pe.overlay_size, ovbuf, sizeof(ovbuf));
        bool is_sig = pe.security.present && pe.security.raw_off == pe.overlay_off && pe.security.size == pe.overlay_size;
        printf("  Overlay     : offset 0x%08X, %s%s\n",
               pe.overlay_off, ovbuf, is_sig ? " (Authenticode signature)" : "");
    }
}

static void print_dos_and_file_hdr(const PeFile& pe) {
    char tsbuf[96];
    fmt_timestamp(pe.fh.TimeDateStamp, tsbuf, sizeof(tsbuf), has_repro_debug(pe));

    print_banner("DOS HEADER");
    printf("  e_magic     : 0x%04X (\"%c%c\")\n", pe.dos.e_magic,
           pe.dos.e_magic & 0xFF, (pe.dos.e_magic >> 8) & 0xFF);
    printf("  e_lfanew    : 0x%08X (NT headers offset)\n", pe.nt_off);
    printf("  e_cp / e_cblp : %u pages / %u last bytes\n", pe.dos.e_cp, pe.dos.e_cblp);

    print_banner("COFF FILE HEADER");
    printf("  Machine              : 0x%04X (%s)\n", pe.fh.Machine, machine_name(pe.fh.Machine));
    printf("  NumberOfSections     : %u\n", pe.fh.NumberOfSections);
    printf("  TimeDateStamp        : %s\n", tsbuf);
    printf("  PointerToSymbolTable : 0x%08X (NumSymbols: %u)\n", pe.fh.PointerToSymbolTable, pe.fh.NumberOfSymbols);
    printf("  SizeOfOptionalHeader : 0x%04X (%u bytes)\n", pe.fh.SizeOfOptionalHeader, pe.fh.SizeOfOptionalHeader);
    printf("  Characteristics      : 0x%04X [%s]\n", pe.fh.Characteristics, file_chars_str(pe.fh.Characteristics).c_str());
}

static void print_opt_hdr(const PeFile& pe) {
    if (pe.fh.SizeOfOptionalHeader < 2 || pe.is_rom) return;
    const PeOptHeader& o = pe.oh;

    print_banner("OPTIONAL HEADER");
    printf("  Magic                : 0x%04X (%s)\n", o.magic, pe.is_64 ? "PE32+" : "PE32");
    printf("  LinkerVersion        : %u.%u\n", o.major_linker, o.minor_linker);

    uint32_t ep_off = 0;
    const PeSection* ep_sec = find_section_by_rva(pe, o.entry_point);
    if (o.entry_point && rva_to_off(pe, o.entry_point, &ep_off)) {
        printf("  EntryPoint           : 0x%08X (file off: 0x%08X, sec: %s)\n",
               o.entry_point, ep_off, ep_sec ? ep_sec->name : "?");
    } else {
        printf("  EntryPoint           : 0x%08X%s\n", o.entry_point, o.entry_point == 0 ? " (none)" : "");
    }

    if (pe.is_64)
        printf("  ImageBase            : 0x%016llX\n", (unsigned long long)o.image_base);
    else
        printf("  ImageBase            : 0x%08llX\n", (unsigned long long)o.image_base);

    printf("  BaseOfCode           : 0x%08X", o.base_of_code);
    if (!pe.is_64) printf("  | BaseOfData: 0x%08X", o.base_of_data);
    printf("\n");

    printf("  SectionAlignment     : 0x%08X  | FileAlignment : 0x%08X\n", o.sec_align, o.file_align);
    printf("  SizeOfImage          : 0x%08X  | SizeOfHeaders : 0x%08X\n", o.size_of_image, o.size_of_headers);
    printf("  SizeOfCode           : 0x%08X  | InitData: 0x%08X | UninitData: 0x%08X\n",
           o.size_of_code, o.size_of_init_data, o.size_of_uninit_data);
    printf("  OS / Subsys / Image  : %u.%u / %u.%u / %u.%u\n",
           o.major_os, o.minor_os, o.major_subsys, o.minor_subsys, o.major_img, o.minor_img);
    printf("  Subsystem            : %u (%s)\n", o.subsystem, subsystem_name(o.subsystem));
    printf("  DllCharacteristics   : 0x%04X [%s]\n", o.dll_chars, dll_chars_str(o.dll_chars).c_str());

    if (o.checksum == 0) {
        printf("  CheckSum             : 0x00000000 %s(not set, calc: 0x%08X)%s\n",
               C_DIM(), pe.calc_checksum, C_RST());
    } else if (o.checksum == pe.calc_checksum) {
        printf("  CheckSum             : 0x%08X %s(valid)%s\n", o.checksum, C_GRN(), C_RST());
    } else {
        printf("  CheckSum             : 0x%08X %s(mismatch, calc: 0x%08X)%s\n",
               o.checksum, C_RED(), pe.calc_checksum, C_RST());
    }

    printf("  Stack Reserve/Commit : 0x%llX / 0x%llX\n",
           (unsigned long long)o.stack_reserve, (unsigned long long)o.stack_commit);
    printf("  Heap  Reserve/Commit : 0x%llX / 0x%llX\n",
           (unsigned long long)o.heap_reserve, (unsigned long long)o.heap_commit);
    printf("  DataDirectories      : %u\n", pe.num_dirs);
}

static void print_data_dirs(const PeFile& pe) {
    if (pe.num_dirs == 0) return;

    print_banner("DATA DIRECTORIES");
    printf("  %-3s %-14s %-10s %-10s %-10s %s\n", "Idx", "Name", "RVA/Off", "FileOff", "Size", "Section");
    printf("  %-3s %-14s %-10s %-10s %-10s %s\n", "---", "--------------", "----------", "----------", "----------", "--------");

    int shown = 0;
    for (uint32_t i = 0; i < pe.num_dirs; i++) {
        IMAGE_DATA_DIRECTORY d = pe.dirs[i];
        if (d.VirtualAddress == 0 && d.Size == 0) continue;
        shown++;

        if (i == IMAGE_DIRECTORY_ENTRY_SECURITY) {
            printf("  %-3u %-14s 0x%08X 0x%08X 0x%08X %s(raw file off)%s\n",
                   i, dir_name(i), d.VirtualAddress, d.VirtualAddress, d.Size, C_DIM(), C_RST());
            continue;
        }

        uint32_t foff = 0;
        bool ok = rva_to_off(pe, d.VirtualAddress, &foff);
        const PeSection* sec = find_section_by_rva(pe, d.VirtualAddress);

        if (ok) {
            printf("  %-3u %-14s 0x%08X 0x%08X 0x%08X %s\n",
                   i, dir_name(i), d.VirtualAddress, foff, d.Size, sec ? sec->name : "-");
        } else {
            printf("  %-3u %-14s 0x%08X %-10s 0x%08X %s\n",
                   i, dir_name(i), d.VirtualAddress, "n/a", d.Size, sec ? sec->name : "-");
        }
    }
    if (!shown) printf("  (all empty)\n");
}

static void print_rich(const PeFile& pe) {
    if (!pe.rich.present) return;

    print_banner("RICH HEADER");
    printf("  Offset: 0x%04X  | XOR Key: 0x%08X  | Entries: %zu\n",
           pe.rich.offset, pe.rich.xor_key, pe.rich.entries.size());
    printf("  %-6s %-8s %-8s %s\n", "ProdID", "Build", "Count", "Tool");
    printf("  %-6s %-8s %-8s %s\n", "------", "--------", "--------", "----------------");
    for (size_t i = 0; i < pe.rich.entries.size(); i++) {
        const RichEntry& e = pe.rich.entries[i];
        printf("  %-6u %-8u %-8u %s\n", e.prod_id, e.build_id, e.count, rich_prod_name(e.prod_id));
    }
}

static void print_sections(const PeFile& pe) {
    print_banner("SECTIONS");
    if (pe.sections.empty()) {
        printf("  (none)\n");
        return;
    }

    printf("  %-8s %-10s %-10s %-10s %-10s %-7s %-4s %s\n",
           "Name", "VirtAddr", "VirtSize", "RawPtr", "RawSize", "Entropy", "Perm", "Flags");
    printf("  %-8s %-10s %-10s %-10s %-10s %-7s %-4s %s\n",
           "--------", "----------", "----------", "----------", "----------", "-------", "----", "--------------------");

    for (size_t i = 0; i < pe.sections.size(); i++) {
        const PeSection& s = pe.sections[i];
        char perm[4];
        perm[0] = (s.chars & IMAGE_SCN_MEM_READ)    ? 'r' : '-';
        perm[1] = (s.chars & IMAGE_SCN_MEM_WRITE)   ? 'w' : '-';
        perm[2] = (s.chars & IMAGE_SCN_MEM_EXECUTE) ? 'x' : '-';
        perm[3] = '\0';

        std::string fl;
        if (s.chars & IMAGE_SCN_CNT_CODE)               fl += "CODE ";
        if (s.chars & IMAGE_SCN_CNT_INITIALIZED_DATA)   fl += "IDATA ";
        if (s.chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA) fl += "UDATA ";
        if (s.chars & IMAGE_SCN_MEM_DISCARDABLE)        fl += "DISC ";
        if (s.chars & IMAGE_SCN_MEM_SHARED)             fl += "SHARED ";

        bool rwx = (perm[0] == 'r' && perm[1] == 'w' && perm[2] == 'x');
        bool high_ent = s.entropy >= 7.2;

        const char* pcol = rwx ? C_RED() : "";
        const char* ecol = high_ent ? C_YEL() : "";

        printf("  %-8s 0x%08X 0x%08X 0x%08X 0x%08X %s%6.2f%s  %s%-4s%s %s%s\n",
               s.name[0] ? s.name : "<empty>",
               s.virt_addr, s.virt_size, s.raw_ptr, s.raw_size,
               ecol, s.entropy, ecol[0] ? C_RST() : "",
               pcol, perm, pcol[0] ? C_RST() : "",
               fl.c_str(),
               high_ent ? "[packed/enc?]" : "");
    }
}

static void print_import_list(const char* title, const std::vector<ImportDll>& dlls, bool full) {
    if (dlls.empty()) return;

    size_t total_fn = 0;
    for (size_t i = 0; i < dlls.size(); i++) total_fn += dlls[i].funcs.size();

    print_banner(title);
    printf("  Total: %zu DLL(s), %zu function(s)\n", dlls.size(), total_fn);

    const size_t cap = full ? (size_t)-1 : 15;
    for (size_t i = 0; i < dlls.size(); i++) {
        const ImportDll& d = dlls[i];
        printf("\n  %s%s%s (%zu imports", C_BOLD(), d.name.c_str(), C_RST(), d.funcs.size());
        if (d.timestamp) {
            char ts[96];
            fmt_timestamp(d.timestamp, ts, sizeof(ts));
            printf(", ts: %s", ts);
        }
        printf(")\n");

        size_t lim = d.funcs.size() < cap ? d.funcs.size() : cap;
        for (size_t j = 0; j < lim; j++) {
            const ImportFunc& fn = d.funcs[j];
            if (fn.by_ordinal)
                printf("    [ord  #%5u]\n", fn.ordinal);
            else
                printf("    [hint 0x%04X] %s\n", fn.hint, fn.name.c_str());
        }
        if (d.funcs.size() > lim) {
            printf("    %s... (+%zu more, use -i or -a to show all)%s\n",
                   C_DIM(), d.funcs.size() - lim, C_RST());
        }
    }
}

static void print_exports(const PeFile& pe, bool full) {
    if (!pe.exports.present) return;
    const ExportInfo& ex = pe.exports;

    char tsbuf[96];
    fmt_timestamp(ex.timestamp, tsbuf, sizeof(tsbuf), has_repro_debug(pe));

    print_banner("EXPORTS");
    printf("  DLL Name     : %s\n", ex.dll_name.empty() ? "<none>" : ex.dll_name.c_str());
    printf("  Timestamp    : %s\n", tsbuf);
    printf("  Ordinal Base : %u\n", ex.ord_base);
    printf("  Functions    : %u (Named: %u, Active: %zu)\n",
           ex.num_funcs, ex.num_names, ex.funcs.size());

    if (ex.funcs.empty()) return;

    printf("\n  %-8s %-10s %s\n", "Ordinal", "RVA", "Name / Forwarder");
    printf("  %-8s %-10s %s\n", "--------", "----------", "--------------------------------");

    size_t cap = full ? ex.funcs.size() : 30;
    size_t lim = ex.funcs.size() < cap ? ex.funcs.size() : cap;

    for (size_t i = 0; i < lim; i++) {
        const ExportFunc& f = ex.funcs[i];
        const char* nm = f.has_name ? f.name.c_str() : "<by ordinal>";
        if (f.is_forwarded) {
            printf("  %-8u 0x%08X %s %s-> %s%s\n",
                   f.ordinal, f.rva, nm, C_YEL(), f.forwarder.c_str(), C_RST());
        } else {
            printf("  %-8u 0x%08X %s\n", f.ordinal, f.rva, nm);
        }
    }
    if (ex.funcs.size() > lim) {
        printf("  %s... (+%zu more, use -e or -a to show all)%s\n",
               C_DIM(), ex.funcs.size() - lim, C_RST());
    }
}

static void print_debug(const PeFile& pe) {
    if (pe.debug.empty()) return;

    print_banner("DEBUG DIRECTORY");
    for (size_t i = 0; i < pe.debug.size(); i++) {
        const DebugEntry& d = pe.debug[i];
        char tsbuf[96];
        fmt_timestamp(d.timestamp, tsbuf, sizeof(tsbuf), d.type == IMAGE_DEBUG_TYPE_REPRO);
        printf("  [%zu] Type: %u (%s) | Size: 0x%X | RVA: 0x%08X | Raw: 0x%08X\n",
               i, d.type, debug_type_name(d.type), d.size, d.rva, d.raw_ptr);
        printf("      Timestamp: %s\n", tsbuf);
        if (d.has_pdb) {
            // GUID microsoft layout
            uint32_t d1; uint16_t d2, d3;
            memcpy(&d1, d.guid, 4);
            memcpy(&d2, d.guid + 4, 2);
            memcpy(&d3, d.guid + 6, 2);
            printf("      PDB : %s%s%s\n", C_BOLD(), d.pdb_path.c_str(), C_RST());
            printf("      GUID: %08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X (Age: %u)\n",
                   d1, d2, d3,
                   d.guid[8], d.guid[9],
                   d.guid[10], d.guid[11], d.guid[12], d.guid[13], d.guid[14], d.guid[15],
                   d.age);
        }
    }
}

static void print_tls(const PeFile& pe) {
    if (!pe.tls.present) return;
    const TlsInfo& t = pe.tls;

    print_banner("TLS DIRECTORY");
    printf("  RawData Start / End : 0x%llX / 0x%llX\n",
           (unsigned long long)t.start_raw, (unsigned long long)t.end_raw);
    printf("  AddressOfIndex      : 0x%llX\n", (unsigned long long)t.addr_index);
    printf("  AddressOfCallBacks  : 0x%llX\n", (unsigned long long)t.addr_callbacks);
    printf("  SizeOfZeroFill      : 0x%X | Characteristics: 0x%X\n", t.size_zero_fill, t.chars);
    if (t.callbacks.empty()) {
        printf("  Callbacks           : none\n");
    } else {
        printf("  Callbacks (%zu):\n", t.callbacks.size());
        for (size_t i = 0; i < t.callbacks.size(); i++) {
            printf("    [%zu] %s0x%llX%s\n", i, C_YEL(), (unsigned long long)t.callbacks[i], C_RST());
        }
    }
}

static void print_load_config(const PeFile& pe) {
    if (!pe.load_cfg.present) return;
    const LoadConfigInfo& lc = pe.load_cfg;

    print_banner("LOAD CONFIG");
    printf("  Size            : 0x%X (%u bytes)\n", lc.size, lc.size);
    if (lc.timestamp) {
        char ts[96];
        fmt_timestamp(lc.timestamp, ts, sizeof(ts));
        printf("  Timestamp       : %s\n", ts);
    }
    if (lc.sec_cookie)
        printf("  SecurityCookie  : 0x%llX\n", (unsigned long long)lc.sec_cookie);
    if (lc.se_handler_table || lc.se_handler_count)
        printf("  SafeSEH Table   : 0x%llX (%llu handlers)\n",
               (unsigned long long)lc.se_handler_table, (unsigned long long)lc.se_handler_count);
    if (lc.guard_cf_check || lc.guard_flags)
        printf("  GuardCF Check   : 0x%llX | GuardFlags: 0x%08X\n",
               (unsigned long long)lc.guard_cf_check, lc.guard_flags);
}

static void print_relocs(const PeFile& pe, bool full) {
    if (!pe.relocs.present) return;

    print_banner("BASE RELOCATIONS");
    printf("  Blocks: %zu | Total fixups: %u\n", pe.relocs.blocks.size(), pe.relocs.total_entries);
    if (!full) return;

    for (size_t i = 0; i < pe.relocs.blocks.size(); i++) {
        printf("  [%3zu] Page RVA: 0x%08X  (%u entries)\n",
               i, pe.relocs.blocks[i].page_rva, pe.relocs.blocks[i].count);
    }
}

static void print_resources(const PeFile& pe) {
    if (!pe.resources.present) return;

    print_banner("RESOURCES");
    printf("  Total entries: %u across %zu type(s)\n",
           pe.resources.total_entries, pe.resources.types.size());
    if (pe.resources.has_version) {
        printf("  VS_FIXEDFILEINFO: File=%u.%u.%u.%u | Product=%u.%u.%u.%u\n",
               pe.resources.file_ver[0], pe.resources.file_ver[1],
               pe.resources.file_ver[2], pe.resources.file_ver[3],
               pe.resources.prod_ver[0], pe.resources.prod_ver[1],
               pe.resources.prod_ver[2], pe.resources.prod_ver[3]);
    }

    printf("\n  %-22s %-8s %s\n", "Type", "Items", "Total Size");
    printf("  %-22s %-8s %s\n", "----------------------", "--------", "----------------");
    for (size_t i = 0; i < pe.resources.types.size(); i++) {
        const ResTypeSummary& t = pe.resources.types[i];
        char tlabel[64];
        if (t.is_named) {
            snprintf(tlabel, sizeof(tlabel), "\"%s\"", t.name.c_str());
        } else {
            const char* nm = res_type_name(t.id);
            if (nm) snprintf(tlabel, sizeof(tlabel), "%s (%u)", nm, t.id);
            else snprintf(tlabel, sizeof(tlabel), "ID #%u", t.id);
        }
        char szbuf[64];
        fmt_size(t.total_bytes, szbuf, sizeof(szbuf));
        printf("  %-22s %-8u %s\n", tlabel, t.count, szbuf);
    }
}

static void print_security(const PeFile& pe) {
    if (!pe.security.present) return;

    print_banner("SECURITY / SIGNATURE");
    printf("  Raw Offset: 0x%08X | Total Size: %u bytes | Certs: %zu\n",
           pe.security.raw_off, pe.security.size, pe.security.certs.size());
    for (size_t i = 0; i < pe.security.certs.size(); i++) {
        const SecurityCert& c = pe.security.certs[i];
        printf("  [%zu] Offset: 0x%08X | Len: %u bytes | Rev: 0x%04X | Type: %u (%s)\n",
               i, c.file_off, c.length, c.revision, c.cert_type, cert_type_name(c.cert_type));
    }
}

static void print_clr(const PeFile& pe) {
    if (!pe.clr.present) return;
    const ClrInfo& c = pe.clr;

    print_banner(".NET CLR HEADER");
    printf("  Runtime Version : %u.%u\n", c.major_rt, c.minor_rt);
    printf("  MetaData        : RVA 0x%08X (Size: 0x%X)\n", c.meta_rva, c.meta_size);
    printf("  Flags           : 0x%08X%s%s%s\n", c.flags,
           (c.flags & COMIMAGE_FLAGS_ILONLY) ? " [ILONLY]" : "",
           (c.flags & COMIMAGE_FLAGS_32BITREQUIRED) ? " [32BITREQ]" : "",
           (c.flags & COMIMAGE_FLAGS_STRONGNAMESIGNED) ? " [STRONGNAME]" : "");
    printf("  EntryPointToken : 0x%08X\n", c.entry_token);
}

void print_pe(const PeFile& pe, const PrintOpts& opts) {
    bool all = !opts.filtered || opts.show_all;
    bool f = opts.filtered && !opts.show_all;

    if (all || opts.headers) {
        print_overview(pe);
        print_dos_and_file_hdr(pe);
        print_opt_hdr(pe);
        print_data_dirs(pe);
    }
    if (all || opts.rich) {
        if (pe.rich.present) print_rich(pe);
        else if (f) printf("[-] no Rich header\n");
    }
    if (all || opts.sections)
        print_sections(pe);
    if (all || opts.imports) {
        bool full_imp = opts.show_all || opts.imports;
        if (!pe.imports.empty() || !pe.delay_imports.empty()) {
            print_import_list("IMPORTS", pe.imports, full_imp);
            print_import_list("DELAY-LOAD IMPORTS", pe.delay_imports, full_imp);
        } else if (f) {
            printf("[-] no imports\n");
        }
    }
    if (all || opts.exports) {
        if (pe.exports.present) print_exports(pe, opts.show_all || opts.exports);
        else if (f) printf("[-] no exports\n");
    }
    if (all || opts.debug) {
        if (!pe.debug.empty()) print_debug(pe);
        else if (f) printf("[-] no debug directory\n");
    }
    if (all || opts.tls) {
        if (pe.tls.present) print_tls(pe);
        else if (f) printf("[-] no TLS directory\n");
    }
    if (all || opts.load_cfg) {
        if (pe.load_cfg.present) print_load_config(pe);
        else if (f) printf("[-] no load config\n");
    }
    if (all || opts.relocs) {
        if (pe.relocs.present) print_relocs(pe, opts.show_all || opts.relocs);
        else if (f) printf("[-] no base relocations\n");
    }
    if (all || opts.resources) {
        if (pe.resources.present) print_resources(pe);
        else if (f) printf("[-] no resources\n");
    }
    if (all || opts.security) {
        if (pe.security.present) print_security(pe);
        else if (f) printf("[-] no security / Authenticode signature\n");
    }
    if (all || opts.clr) {
        if (pe.clr.present) print_clr(pe);
        else if (f) printf("[-] no .NET CLR header\n");
    }

    printf("\n");
}
