// SPDX-License-Identifier: MIT
#include "pe_parser.h"

#include <stdio.h>
#include <string.h>
#include <stddef.h>
#include <math.h>
#include <algorithm>

template <typename T>
static bool read_at(const PeFile& pe, size_t off, T* out) {
    if (off > pe.size || sizeof(T) > pe.size - off)
        return false;
    memcpy(out, pe.raw.data() + off, sizeof(T));
    return true;
}

static const uint8_t* ptr_at(const PeFile& pe, size_t off, size_t len) {
    if (off > pe.size || len > pe.size - off)
        return nullptr;
    return pe.raw.data() + off;
}

static std::string read_cstr(const PeFile& pe, size_t off, size_t max_len = 256) {
    std::string res;
    if (off >= pe.size)
        return res;
    size_t limit = pe.size - off;
    if (limit > max_len) limit = max_len;
    const uint8_t* p = pe.raw.data() + off;
    size_t n = 0;
    while (n < limit && p[n] != 0) n++;
    res.assign((const char*)p, n);
    return res;
}

bool rva_to_off(const PeFile& pe, uint32_t rva, uint32_t* out_off) {
    for (size_t i = 0; i < pe.sections.size(); i++) {
        const PeSection& s = pe.sections[i];
        uint32_t vs = s.virt_size ? s.virt_size : s.raw_size;
        if (rva >= s.virt_addr && (uint64_t)rva < (uint64_t)s.virt_addr + vs) {
            uint32_t delta = rva - s.virt_addr;
            if (delta >= s.raw_size)
                return false; // no init bss region
            uint64_t off = (uint64_t)s.raw_ptr + delta;
            if (off >= pe.size)
                return false;
            *out_off = (uint32_t)off;
            return true;
        }
    }

    // fallback
    if (rva < pe.oh.size_of_headers && rva < pe.size) {
        *out_off = rva;
        return true;
    }
    return false;
}

const PeSection* find_section_by_rva(const PeFile& pe, uint32_t rva) {
    for (size_t i = 0; i < pe.sections.size(); i++) {
        const PeSection& s = pe.sections[i];
        uint32_t vs = s.virt_size ? s.virt_size : s.raw_size;
        if (rva >= s.virt_addr && (uint64_t)rva < (uint64_t)s.virt_addr + vs)
            return &s;
    }
    return nullptr;
}

const char* get_file_type_str(const PeFile& pe) {
    if (pe.is_rom) return "ROM";
    if (pe.oh.subsystem == IMAGE_SUBSYSTEM_NATIVE)
        return "SYS (Driver / Native)";
    if (pe.oh.subsystem == IMAGE_SUBSYSTEM_EFI_APPLICATION ||
        pe.oh.subsystem == IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER ||
        pe.oh.subsystem == IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER)
        return "EFI";
    if (pe.fh.Characteristics & IMAGE_FILE_DLL)
        return "DLL";
    if (pe.fh.Characteristics & IMAGE_FILE_EXECUTABLE_IMAGE)
        return "EXE";
    return "PE";
}

static double calc_entropy(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0.0;
    uint32_t freq[256] = {};
    for (size_t i = 0; i < len; i++)
        freq[data[i]]++;

    double ent = 0.0;
    double dlen = (double)len;
    for (int i = 0; i < 256; i++) {
        if (freq[i] == 0) continue;
        double p = (double)freq[i] / dlen;
        ent -= p * log2(p);
    }
    return ent;
}

static uint32_t calc_pe_checksum(const PeFile& pe) {
    if (pe.size == 0) return 0;
    uint64_t sum = 0;
    size_t csum_off = pe.checksum_off;
    size_t i = 0;

    while (i + 1 < pe.size) {
        // skip 4b checksum in opt header
        if (csum_off && (i == csum_off || i == csum_off + 2)) {
            i += 2;
            continue;
        }
        uint16_t w = (uint16_t)pe.raw[i] | ((uint16_t)pe.raw[i + 1] << 8);
        sum += w;
        sum = (sum & 0xFFFF) + (sum >> 16);
        i += 2;
    }
    if (i < pe.size) {
        sum += pe.raw[i];
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint32_t)(sum + pe.size);
}

static void parse_rich_header(PeFile& pe) {
    // rich header
    if (pe.nt_off <= 0x80 || pe.nt_off > pe.size)
        return;

    const uint32_t RICH_SIG = 0x68636952; // "Rich"
    const uint32_t DANS_SIG = 0x536E6144; // "DanS"

    uint32_t rich_pos = 0;
    for (uint32_t pos = pe.nt_off - 8; pos >= 0x40; pos -= 4) {
        uint32_t v = 0;
        if (!read_at(pe, pos, &v)) break;
        if (v == RICH_SIG) {
            rich_pos = pos;
            break;
        }
        if (pos < 0x44) break;
    }
    if (!rich_pos) return;

    uint32_t key = 0;
    if (!read_at(pe, rich_pos + 4, &key)) return;

    uint32_t dans_pos = 0;
    for (uint32_t pos = rich_pos - 4; pos >= 0x40; pos -= 4) {
        uint32_t v = 0;
        if (!read_at(pe, pos, &v)) break;
        if ((v ^ key) == DANS_SIG) {
            dans_pos = pos;
            break;
        }
        if (pos < 0x44) break;
    }
    if (!dans_pos) return;

    pe.rich.present = true;
    pe.rich.xor_key = key;
    pe.rich.offset = dans_pos;

    for (uint32_t pos = dans_pos + 16; pos + 8 <= rich_pos; pos += 8) {
        uint32_t comp_id = 0, cnt = 0;
        read_at(pe, pos, &comp_id);
        read_at(pe, pos + 4, &cnt);
        comp_id ^= key;
        cnt ^= key;
        if (comp_id == 0 && cnt == 0) continue;

        RichEntry e;
        e.prod_id = (uint16_t)(comp_id >> 16);
        e.build_id = (uint16_t)(comp_id & 0xFFFF);
        e.count = cnt;
        pe.rich.entries.push_back(e);
    }
}

static void parse_thunk_list(const PeFile& pe, uint32_t thunk_rva, std::vector<ImportFunc>& out) {
    uint32_t off = 0;
    if (!rva_to_off(pe, thunk_rva, &off)) return;

    const size_t max_funcs = 8192;
    for (size_t i = 0; i < max_funcs; i++) {
        uint64_t val = 0;
        if (pe.is_64) {
            if (!read_at(pe, off + i * 8, &val)) break;
        } else {
            uint32_t v32 = 0;
            if (!read_at(pe, off + i * 4, &v32)) break;
            val = v32;
        }
        if (val == 0) break;

        ImportFunc fn;
        uint64_t ord_flag = pe.is_64 ? IMAGE_ORDINAL_FLAG64 : IMAGE_ORDINAL_FLAG32;
        if (val & ord_flag) {
            fn.by_ordinal = true;
            fn.ordinal = (uint16_t)(val & 0xFFFF);
        } else {
            uint32_t ibn_off = 0;
            if (rva_to_off(pe, (uint32_t)(val & 0x7FFFFFFF), &ibn_off)) {
                read_at(pe, ibn_off, &fn.hint);
                fn.name = read_cstr(pe, ibn_off + 2, 256);
            } else {
                fn.name = "<bad rva>";
            }
        }
        out.push_back(fn);
    }
}

static void parse_imports(PeFile& pe) {
    if (pe.num_dirs <= IMAGE_DIRECTORY_ENTRY_IMPORT) return;
    IMAGE_DATA_DIRECTORY dir = pe.dirs[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0) return;

    uint32_t off = 0;
    if (!rva_to_off(pe, dir.VirtualAddress, &off)) return;

    const size_t max_dlls = 1024;
    for (size_t i = 0; i < max_dlls; i++) {
        IMAGE_IMPORT_DESCRIPTOR desc = {};
        if (!read_at(pe, off + i * sizeof(desc), &desc)) break;
        if (desc.Name == 0 && desc.FirstThunk == 0 && desc.OriginalFirstThunk == 0)
            break;

        ImportDll dll;
        uint32_t name_off = 0;
        if (rva_to_off(pe, desc.Name, &name_off))
            dll.name = read_cstr(pe, name_off, 256);
        else
            dll.name = "<invalid>";

        dll.timestamp = desc.TimeDateStamp;
        dll.oft = desc.OriginalFirstThunk;
        dll.ft = desc.FirstThunk;

        uint32_t lookup_rva = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;
        if (lookup_rva)
            parse_thunk_list(pe, lookup_rva, dll.funcs);

        pe.imports.push_back(dll);
    }
}

static void parse_delay_imports(PeFile& pe) {
    if (pe.num_dirs <= IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT) return;
    IMAGE_DATA_DIRECTORY dir = pe.dirs[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0) return;

    uint32_t off = 0;
    if (!rva_to_off(pe, dir.VirtualAddress, &off)) return;

    const size_t max_dlls = 512;
    for (size_t i = 0; i < max_dlls; i++) {
        IMAGE_DELAYLOAD_DESCRIPTOR desc = {};
        if (!read_at(pe, off + i * sizeof(desc), &desc)) break;
        if (desc.DllNameRVA == 0 && desc.ImportNameTableRVA == 0)
            break;

        bool rva_based = (desc.Attributes.AllAttributes & 1) != 0;
        auto to_rva = [&](uint32_t v) -> uint32_t {
            if (rva_based) return v;
            if (v >= pe.oh.image_base) return (uint32_t)(v - pe.oh.image_base);
            return v;
        };

        ImportDll dll;
        uint32_t name_off = 0;
        if (rva_to_off(pe, to_rva(desc.DllNameRVA), &name_off))
            dll.name = read_cstr(pe, name_off, 256);
        else
            dll.name = "<invalid>";

        dll.timestamp = desc.TimeDateStamp;
        dll.oft = to_rva(desc.ImportNameTableRVA);
        dll.ft = to_rva(desc.ImportAddressTableRVA);

        if (dll.oft)
            parse_thunk_list(pe, dll.oft, dll.funcs);

        pe.delay_imports.push_back(dll);
    }
}

static void parse_exports(PeFile& pe) {
    if (pe.num_dirs <= IMAGE_DIRECTORY_ENTRY_EXPORT) return;
    IMAGE_DATA_DIRECTORY dir = pe.dirs[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0) return;

    uint32_t off = 0;
    if (!rva_to_off(pe, dir.VirtualAddress, &off)) return;

    IMAGE_EXPORT_DIRECTORY exp = {};
    if (!read_at(pe, off, &exp)) return;

    pe.exports.present = true;
    pe.exports.timestamp = exp.TimeDateStamp;
    pe.exports.ord_base = exp.Base;
    pe.exports.num_funcs = exp.NumberOfFunctions;
    pe.exports.num_names = exp.NumberOfNames;

    uint32_t dll_off = 0;
    if (rva_to_off(pe, exp.Name, &dll_off))
        pe.exports.dll_name = read_cstr(pe, dll_off, 256);

    uint32_t nfuncs = exp.NumberOfFunctions;
    uint32_t nnames = exp.NumberOfNames;
    if (nfuncs > 65536) nfuncs = 65536;
    if (nnames > 65536) nnames = 65536;

    std::vector<std::string> names_by_idx(nfuncs);

    uint32_t names_off = 0, ords_off = 0, funcs_off = 0;
    if (rva_to_off(pe, exp.AddressOfNames, &names_off) &&
        rva_to_off(pe, exp.AddressOfNameOrdinals, &ords_off)) {
        for (uint32_t i = 0; i < nnames; i++) {
            uint32_t name_rva = 0;
            uint16_t ord_idx = 0;
            if (!read_at(pe, names_off + (size_t)i * 4, &name_rva)) break;
            if (!read_at(pe, ords_off + (size_t)i * 2, &ord_idx)) break;

            if (ord_idx < nfuncs) {
                uint32_t s_off = 0;
                if (rva_to_off(pe, name_rva, &s_off))
                    names_by_idx[ord_idx] = read_cstr(pe, s_off, 256);
            }
        }
    }

    if (rva_to_off(pe, exp.AddressOfFunctions, &funcs_off)) {
        for (uint32_t i = 0; i < nfuncs; i++) {
            uint32_t fn_rva = 0;
            if (!read_at(pe, funcs_off + (size_t)i * 4, &fn_rva)) break;
            if (fn_rva == 0) continue; // unused ordinal slot

            ExportFunc ef;
            ef.ordinal = exp.Base + i;
            ef.rva = fn_rva;
            if (!names_by_idx[i].empty()) {
                ef.has_name = true;
                ef.name = names_by_idx[i];
            }

            if (fn_rva >= dir.VirtualAddress &&
                (uint64_t)fn_rva < (uint64_t)dir.VirtualAddress + dir.Size) {
                uint32_t fwd_off = 0;
                if (rva_to_off(pe, fn_rva, &fwd_off)) {
                    ef.is_forwarded = true;
                    ef.forwarder = read_cstr(pe, fwd_off, 256);
                }
            }
            pe.exports.funcs.push_back(ef);
        }
    }
}

static void parse_debug(PeFile& pe) {
    if (pe.num_dirs <= IMAGE_DIRECTORY_ENTRY_DEBUG) return;
    IMAGE_DATA_DIRECTORY dir = pe.dirs[IMAGE_DIRECTORY_ENTRY_DEBUG];
    if (dir.VirtualAddress == 0 || dir.Size < sizeof(IMAGE_DEBUG_DIRECTORY)) return;

    uint32_t off = 0;
    if (!rva_to_off(pe, dir.VirtualAddress, &off)) return;

    uint32_t cnt = dir.Size / sizeof(IMAGE_DEBUG_DIRECTORY);
    if (cnt > 64) cnt = 64;

    for (uint32_t i = 0; i < cnt; i++) {
        IMAGE_DEBUG_DIRECTORY d = {};
        if (!read_at(pe, off + (size_t)i * sizeof(d), &d)) break;

        DebugEntry e;
        e.type = d.Type;
        e.timestamp = d.TimeDateStamp;
        e.size = d.SizeOfData;
        e.rva = d.AddressOfRawData;
        e.raw_ptr = d.PointerToRawData;

        if (d.Type == IMAGE_DEBUG_TYPE_CODEVIEW && d.PointerToRawData && d.SizeOfData >= 24) {
            uint32_t cv_sig = 0;
            if (read_at(pe, d.PointerToRawData, &cv_sig)) {
                if (cv_sig == 0x53445352) { // RSDS
                    const uint8_t* g = ptr_at(pe, d.PointerToRawData + 4, 16);
                    if (g && read_at(pe, d.PointerToRawData + 20, &e.age)) {
                        memcpy(e.guid, g, 16);
                        size_t max_pdb = d.SizeOfData > 24 ? (d.SizeOfData - 24) : 0;
                        if (max_pdb > 512) max_pdb = 512;
                        e.pdb_path = read_cstr(pe, d.PointerToRawData + 24, max_pdb);
                        e.has_pdb = true;
                    }
                } else if (cv_sig == 0x3031424E && d.SizeOfData >= 16) { // NB10
                    read_at(pe, d.PointerToRawData + 12, &e.age);
                    size_t max_pdb = d.SizeOfData > 16 ? (d.SizeOfData - 16) : 0;
                    if (max_pdb > 512) max_pdb = 512;
                    e.pdb_path = read_cstr(pe, d.PointerToRawData + 16, max_pdb);
                    e.has_pdb = true;
                }
            }
        }
        pe.debug.push_back(e);
    }
}

static void parse_tls(PeFile& pe) {
    if (pe.num_dirs <= IMAGE_DIRECTORY_ENTRY_TLS) return;
    IMAGE_DATA_DIRECTORY dir = pe.dirs[IMAGE_DIRECTORY_ENTRY_TLS];
    if (dir.VirtualAddress == 0) return;

    uint32_t off = 0;
    if (!rva_to_off(pe, dir.VirtualAddress, &off)) return;

    if (pe.is_64) {
        IMAGE_TLS_DIRECTORY64 t = {};
        if (!read_at(pe, off, &t)) return;
        pe.tls.present = true;
        pe.tls.start_raw = t.StartAddressOfRawData;
        pe.tls.end_raw = t.EndAddressOfRawData;
        pe.tls.addr_index = t.AddressOfIndex;
        pe.tls.addr_callbacks = t.AddressOfCallBacks;
        pe.tls.size_zero_fill = t.SizeOfZeroFill;
        pe.tls.chars = t.Characteristics;
    } else {
        IMAGE_TLS_DIRECTORY32 t = {};
        if (!read_at(pe, off, &t)) return;
        pe.tls.present = true;
        pe.tls.start_raw = t.StartAddressOfRawData;
        pe.tls.end_raw = t.EndAddressOfRawData;
        pe.tls.addr_index = t.AddressOfIndex;
        pe.tls.addr_callbacks = t.AddressOfCallBacks;
        pe.tls.size_zero_fill = t.SizeOfZeroFill;
        pe.tls.chars = t.Characteristics;
    }

    if (pe.tls.addr_callbacks > pe.oh.image_base) {
        uint64_t cb_rva = pe.tls.addr_callbacks - pe.oh.image_base;
        uint32_t cb_off = 0;
        if (cb_rva <= 0xFFFFFFFFULL && rva_to_off(pe, (uint32_t)cb_rva, &cb_off)) {
            for (size_t i = 0; i < 64; i++) {
                uint64_t cb = 0;
                if (pe.is_64) {
                    if (!read_at(pe, cb_off + i * 8, &cb)) break;
                } else {
                    uint32_t cb32 = 0;
                    if (!read_at(pe, cb_off + i * 4, &cb32)) break;
                    cb = cb32;
                }
                if (cb == 0) break;
                pe.tls.callbacks.push_back(cb);
            }
        }
    }
}

static void parse_relocs(PeFile& pe) {
    if (pe.num_dirs <= IMAGE_DIRECTORY_ENTRY_BASERELOC) return;
    IMAGE_DATA_DIRECTORY dir = pe.dirs[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (dir.VirtualAddress == 0 || dir.Size < sizeof(IMAGE_BASE_RELOCATION)) return;

    uint32_t base_off = 0;
    if (!rva_to_off(pe, dir.VirtualAddress, &base_off)) return;

    pe.relocs.present = true;
    uint32_t pos = 0;
    while (pos + sizeof(IMAGE_BASE_RELOCATION) <= dir.Size && pe.relocs.blocks.size() < 4096) {
        IMAGE_BASE_RELOCATION blk = {};
        if (!read_at(pe, base_off + pos, &blk)) break;
        if (blk.SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) break;
        if (pos + blk.SizeOfBlock > dir.Size) break;

        uint32_t n = (blk.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
        uint32_t real_cnt = 0;
        for (uint32_t i = 0; i < n; i++) {
            uint16_t entry = 0;
            if (!read_at(pe, base_off + pos + sizeof(IMAGE_BASE_RELOCATION) + i * 2, &entry))
                break;
            if ((entry >> 12) != IMAGE_REL_BASED_ABSOLUTE)
                real_cnt++;
        }

        RelocBlock rb;
        rb.page_rva = blk.VirtualAddress;
        rb.count = real_cnt;
        pe.relocs.blocks.push_back(rb);
        pe.relocs.total_entries += real_cnt;
        pos += blk.SizeOfBlock;
    }
}

static void parse_load_config(PeFile& pe) {
    if (pe.num_dirs <= IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) return;
    IMAGE_DATA_DIRECTORY dir = pe.dirs[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
    if (dir.VirtualAddress == 0 || dir.Size < 4) return;

    uint32_t off = 0;
    if (!rva_to_off(pe, dir.VirtualAddress, &off)) return;

    uint32_t sz = 0;
    if (!read_at(pe, off, &sz) || sz < 4) return;
    if (off + sz > pe.size) sz = (uint32_t)(pe.size - off);

    pe.load_cfg.present = true;
    pe.load_cfg.size = sz;

    if (pe.is_64) {
        IMAGE_LOAD_CONFIG_DIRECTORY64 lc = {};
        size_t copy_sz = sz < sizeof(lc) ? sz : sizeof(lc);
        memcpy(&lc, pe.raw.data() + off, copy_sz);

        if (sz >= offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, TimeDateStamp) + 4)
            pe.load_cfg.timestamp = lc.TimeDateStamp;
        if (sz >= offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, SecurityCookie) + 8)
            pe.load_cfg.sec_cookie = lc.SecurityCookie;
        if (sz >= offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, SEHandlerCount) + 8) {
            pe.load_cfg.se_handler_table = lc.SEHandlerTable;
            pe.load_cfg.se_handler_count = lc.SEHandlerCount;
        }
        if (sz >= offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardFlags) + 4) {
            pe.load_cfg.guard_cf_check = lc.GuardCFCheckFunctionPointer;
            pe.load_cfg.guard_flags = lc.GuardFlags;
        }
    } else {
        IMAGE_LOAD_CONFIG_DIRECTORY32 lc = {};
        size_t copy_sz = sz < sizeof(lc) ? sz : sizeof(lc);
        memcpy(&lc, pe.raw.data() + off, copy_sz);

        if (sz >= offsetof(IMAGE_LOAD_CONFIG_DIRECTORY32, TimeDateStamp) + 4)
            pe.load_cfg.timestamp = lc.TimeDateStamp;
        if (sz >= offsetof(IMAGE_LOAD_CONFIG_DIRECTORY32, SecurityCookie) + 4)
            pe.load_cfg.sec_cookie = lc.SecurityCookie;
        if (sz >= offsetof(IMAGE_LOAD_CONFIG_DIRECTORY32, SEHandlerCount) + 4) {
            pe.load_cfg.se_handler_table = lc.SEHandlerTable;
            pe.load_cfg.se_handler_count = lc.SEHandlerCount;
        }
        if (sz >= offsetof(IMAGE_LOAD_CONFIG_DIRECTORY32, GuardFlags) + 4) {
            pe.load_cfg.guard_cf_check = lc.GuardCFCheckFunctionPointer;
            pe.load_cfg.guard_flags = lc.GuardFlags;
        }
    }
}

static std::string read_res_name(const PeFile& pe, uint32_t res_base, uint32_t name_off) {
    uint32_t off = res_base + name_off;
    uint16_t len = 0;
    if (!read_at(pe, off, &len)) return "";
    if (len > 128) len = 128;

    std::string out;
    out.reserve(len);
    for (uint16_t i = 0; i < len; i++) {
        uint16_t ch = 0;
        if (!read_at(pe, off + 2 + (size_t)i * 2, &ch)) break;
        out.push_back((ch >= 0x20 && ch < 0x7F) ? (char)ch : '?');
    }
    return out;
}

static void extract_version_info(PeFile& pe, uint32_t data_rva, uint32_t data_sz) {
    if (pe.resources.has_version || data_sz < 52) return;
    uint32_t off = 0;
    if (!rva_to_off(pe, data_rva, &off)) return;

    uint32_t scan = data_sz < 4096 ? data_sz : 4096;
    if (off + scan > pe.size) scan = (uint32_t)(pe.size - off);

    // VS_FIXEDFILEINFO start with 0xFEEF04BD
    for (uint32_t p = 0; p + 24 <= scan; p += 4) {
        uint32_t sig = 0;
        if (!read_at(pe, off + p, &sig)) break;
        if (sig == 0xFEEF04BD) {
            uint32_t fms = 0, fls = 0, pms = 0, pls = 0;
            read_at(pe, off + p + 8, &fms);
            read_at(pe, off + p + 12, &fls);
            read_at(pe, off + p + 16, &pms);
            read_at(pe, off + p + 20, &pls);

            pe.resources.has_version = true;
            pe.resources.file_ver[0] = (uint16_t)(fms >> 16);
            pe.resources.file_ver[1] = (uint16_t)(fms & 0xFFFF);
            pe.resources.file_ver[2] = (uint16_t)(fls >> 16);
            pe.resources.file_ver[3] = (uint16_t)(fls & 0xFFFF);
            pe.resources.prod_ver[0] = (uint16_t)(pms >> 16);
            pe.resources.prod_ver[1] = (uint16_t)(pms & 0xFFFF);
            pe.resources.prod_ver[2] = (uint16_t)(pls >> 16);
            pe.resources.prod_ver[3] = (uint16_t)(pls & 0xFFFF);
            return;
        }
    }
}

static void walk_res_dir(PeFile& pe, uint32_t res_base, uint32_t dir_off,
                         int depth, bool is_ver_type,
                         ResTypeSummary& sum, uint32_t& guard_cnt) {
    if (depth > 3 || guard_cnt > 10000) return;

    IMAGE_RESOURCE_DIRECTORY rdir = {};
    if (!read_at(pe, res_base + dir_off, &rdir)) return;

    uint32_t total = (uint32_t)rdir.NumberOfNamedEntries + rdir.NumberOfIdEntries;
    if (total > 4096) total = 4096;

    uint32_t ent_off = res_base + dir_off + sizeof(IMAGE_RESOURCE_DIRECTORY);
    for (uint32_t i = 0; i < total && guard_cnt < 10000; i++) {
        IMAGE_RESOURCE_DIRECTORY_ENTRY ent = {};
        if (!read_at(pe, ent_off + (size_t)i * sizeof(ent), &ent)) break;

        if (ent.DataIsDirectory) {
            walk_res_dir(pe, res_base, ent.OffsetToDirectory, depth + 1, is_ver_type, sum, guard_cnt);
        } else {
            IMAGE_RESOURCE_DATA_ENTRY de = {};
            if (read_at(pe, res_base + ent.OffsetToData, &de)) {
                sum.count++;
                sum.total_bytes += de.Size;
                pe.resources.total_entries++;
                guard_cnt++;
                if (is_ver_type)
                    extract_version_info(pe, de.OffsetToData, de.Size);
            }
        }
    }
}

static void parse_resources(PeFile& pe) {
    if (pe.num_dirs <= IMAGE_DIRECTORY_ENTRY_RESOURCE) return;
    IMAGE_DATA_DIRECTORY dir = pe.dirs[IMAGE_DIRECTORY_ENTRY_RESOURCE];
    if (dir.VirtualAddress == 0 || dir.Size == 0) return;

    uint32_t res_base = 0;
    if (!rva_to_off(pe, dir.VirtualAddress, &res_base)) return;

    IMAGE_RESOURCE_DIRECTORY root = {};
    if (!read_at(pe, res_base, &root)) return;

    pe.resources.present = true;
    uint32_t total = (uint32_t)root.NumberOfNamedEntries + root.NumberOfIdEntries;
    if (total > 512) total = 512;

    uint32_t guard_cnt = 0;
    uint32_t ent_off = res_base + sizeof(IMAGE_RESOURCE_DIRECTORY);
    for (uint32_t i = 0; i < total; i++) {
        IMAGE_RESOURCE_DIRECTORY_ENTRY ent = {};
        if (!read_at(pe, ent_off + (size_t)i * sizeof(ent), &ent)) break;

        ResTypeSummary s;
        if (ent.NameIsString) {
            s.is_named = true;
            s.name = read_res_name(pe, res_base, ent.NameOffset);
        } else {
            s.id = ent.Id;
        }

        bool is_ver = (!s.is_named && s.id == 16);
        if (ent.DataIsDirectory) {
            walk_res_dir(pe, res_base, ent.OffsetToDirectory, 1, is_ver, s, guard_cnt);
        }
        pe.resources.types.push_back(s);
    }
}

static void parse_security(PeFile& pe) {
    if (pe.num_dirs <= IMAGE_DIRECTORY_ENTRY_SECURITY) return;
    IMAGE_DATA_DIRECTORY dir = pe.dirs[IMAGE_DIRECTORY_ENTRY_SECURITY];
    if (dir.VirtualAddress == 0 || dir.Size < 8) return;

    // quirk: security directory va is raw file offset, not rva
    if ((uint64_t)dir.VirtualAddress + dir.Size > pe.size) return;

    pe.security.present = true;
    pe.security.raw_off = dir.VirtualAddress;
    pe.security.size = dir.Size;

    uint32_t pos = 0;
    while (pos + 8 <= dir.Size && pe.security.certs.size() < 16) {
        uint32_t len = 0;
        uint16_t rev = 0, type = 0;
        uint32_t cur = dir.VirtualAddress + pos;
        if (!read_at(pe, cur, &len) ||
            !read_at(pe, cur + 4, &rev) ||
            !read_at(pe, cur + 6, &type))
            break;
        if (len < 8 || pos + len > dir.Size) break;

        SecurityCert c;
        c.length = len;
        c.revision = rev;
        c.cert_type = type;
        c.file_off = cur;
        pe.security.certs.push_back(c);

        uint32_t step = (len + 7) & ~7u;
        if (step == 0 || pos + step <= pos) break;
        pos += step;
    }
}

static void parse_clr(PeFile& pe) {
    if (pe.num_dirs <= IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR) return;
    IMAGE_DATA_DIRECTORY dir = pe.dirs[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR];
    if (dir.VirtualAddress == 0 || dir.Size < sizeof(IMAGE_COR20_HEADER)) return;

    uint32_t off = 0;
    if (!rva_to_off(pe, dir.VirtualAddress, &off)) return;

    IMAGE_COR20_HEADER cor = {};
    if (!read_at(pe, off, &cor)) return;

    pe.clr.present = true;
    pe.clr.major_rt = cor.MajorRuntimeVersion;
    pe.clr.minor_rt = cor.MinorRuntimeVersion;
    pe.clr.meta_rva = cor.MetaData.VirtualAddress;
    pe.clr.meta_size = cor.MetaData.Size;
    pe.clr.flags = cor.Flags;
    pe.clr.entry_token = cor.EntryPointToken;
}

bool load_pe(const char* path, PeFile& pe, std::string& err) {
    pe = PeFile{};
    pe.path = path;

    FILE* f = nullptr;
    if (fopen_s(&f, path, "rb") != 0 || !f) {
        err = "cant open file";
        return false;
    }

    if (_fseeki64(f, 0, SEEK_END) != 0) {
        fclose(f);
        err = "seek failed";
        return false;
    }
    int64_t fsz = _ftelli64(f);
    if (fsz <= 0) {
        fclose(f);
        err = "file is empty";
        return false;
    }
    if (fsz < (int64_t)sizeof(IMAGE_DOS_HEADER)) {
        fclose(f);
        err = "file too small for DOS header";
        return false;
    }
    _fseeki64(f, 0, SEEK_SET);

    pe.size = (size_t)fsz;
    pe.raw.resize(pe.size);
    size_t got = fread(pe.raw.data(), 1, pe.size, f);
    fclose(f);
    if (got != pe.size) {
        err = "short read";
        return false;
    }

    // dos header
    if (!read_at(pe, 0, &pe.dos) || pe.dos.e_magic != IMAGE_DOS_SIGNATURE) {
        err = "bad DOS magic (not MZ)";
        return false;
    }
    if (pe.dos.e_lfanew < 0 || (size_t)pe.dos.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER) > pe.size) {
        err = "invalid e_lfanew offset";
        return false;
    }

    pe.nt_off = (uint32_t)pe.dos.e_lfanew;
    uint32_t nt_sig = 0;
    if (!read_at(pe, pe.nt_off, &nt_sig) || nt_sig != IMAGE_NT_SIGNATURE) {
        err = "bad NT signature (not PE\\0\\0)";
        return false;
    }

    if (!read_at(pe, pe.nt_off + 4, &pe.fh)) {
        err = "truncated COFF file header";
        return false;
    }

    // opt header
    uint32_t opt_off = pe.nt_off + 4 + sizeof(IMAGE_FILE_HEADER);
    uint32_t opt_sz = pe.fh.SizeOfOptionalHeader;
    if ((uint64_t)opt_off + opt_sz > pe.size) {
        err = "optional header goes past EOF";
        return false;
    }

    if (opt_sz >= 2) {
        uint16_t magic = 0;
        read_at(pe, opt_off, &magic);
        pe.oh.magic = magic;

        if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
            pe.is_64 = false;
            size_t fixed_sz = offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory);
            if (opt_sz < fixed_sz) {
                err = "truncated PE32 optional header";
                return false;
            }
            IMAGE_OPTIONAL_HEADER32 h32 = {};
            memcpy(&h32, pe.raw.data() + opt_off, fixed_sz);

            pe.oh.major_linker = h32.MajorLinkerVersion;
            pe.oh.minor_linker = h32.MinorLinkerVersion;
            pe.oh.size_of_code = h32.SizeOfCode;
            pe.oh.size_of_init_data = h32.SizeOfInitializedData;
            pe.oh.size_of_uninit_data = h32.SizeOfUninitializedData;
            pe.oh.entry_point = h32.AddressOfEntryPoint;
            pe.oh.base_of_code = h32.BaseOfCode;
            pe.oh.base_of_data = h32.BaseOfData;
            pe.oh.image_base = h32.ImageBase;
            pe.oh.sec_align = h32.SectionAlignment;
            pe.oh.file_align = h32.FileAlignment;
            pe.oh.major_os = h32.MajorOperatingSystemVersion;
            pe.oh.minor_os = h32.MinorOperatingSystemVersion;
            pe.oh.major_img = h32.MajorImageVersion;
            pe.oh.minor_img = h32.MinorImageVersion;
            pe.oh.major_subsys = h32.MajorSubsystemVersion;
            pe.oh.minor_subsys = h32.MinorSubsystemVersion;
            pe.oh.size_of_image = h32.SizeOfImage;
            pe.oh.size_of_headers = h32.SizeOfHeaders;
            pe.oh.checksum = h32.CheckSum;
            pe.oh.subsystem = h32.Subsystem;
            pe.oh.dll_chars = h32.DllCharacteristics;
            pe.oh.stack_reserve = h32.SizeOfStackReserve;
            pe.oh.stack_commit = h32.SizeOfStackCommit;
            pe.oh.heap_reserve = h32.SizeOfHeapReserve;
            pe.oh.heap_commit = h32.SizeOfHeapCommit;
            pe.oh.num_rva_sizes = h32.NumberOfRvaAndSizes;

            pe.checksum_off = opt_off + (uint32_t)offsetof(IMAGE_OPTIONAL_HEADER32, CheckSum);

            uint32_t avail = (uint32_t)((opt_sz - fixed_sz) / sizeof(IMAGE_DATA_DIRECTORY));
            pe.num_dirs = std::min({ pe.oh.num_rva_sizes, avail, (uint32_t)IMAGE_NUMBEROF_DIRECTORY_ENTRIES });
            for (uint32_t i = 0; i < pe.num_dirs; i++)
                read_at(pe, opt_off + fixed_sz + (size_t)i * sizeof(IMAGE_DATA_DIRECTORY), &pe.dirs[i]);

        } else if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            pe.is_64 = true;
            size_t fixed_sz = offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory);
            if (opt_sz < fixed_sz) {
                err = "truncated PE32+ optional header";
                return false;
            }
            IMAGE_OPTIONAL_HEADER64 h64 = {};
            memcpy(&h64, pe.raw.data() + opt_off, fixed_sz);

            pe.oh.major_linker = h64.MajorLinkerVersion;
            pe.oh.minor_linker = h64.MinorLinkerVersion;
            pe.oh.size_of_code = h64.SizeOfCode;
            pe.oh.size_of_init_data = h64.SizeOfInitializedData;
            pe.oh.size_of_uninit_data = h64.SizeOfUninitializedData;
            pe.oh.entry_point = h64.AddressOfEntryPoint;
            pe.oh.base_of_code = h64.BaseOfCode;
            pe.oh.image_base = h64.ImageBase;
            pe.oh.sec_align = h64.SectionAlignment;
            pe.oh.file_align = h64.FileAlignment;
            pe.oh.major_os = h64.MajorOperatingSystemVersion;
            pe.oh.minor_os = h64.MinorOperatingSystemVersion;
            pe.oh.major_img = h64.MajorImageVersion;
            pe.oh.minor_img = h64.MinorImageVersion;
            pe.oh.major_subsys = h64.MajorSubsystemVersion;
            pe.oh.minor_subsys = h64.MinorSubsystemVersion;
            pe.oh.size_of_image = h64.SizeOfImage;
            pe.oh.size_of_headers = h64.SizeOfHeaders;
            pe.oh.checksum = h64.CheckSum;
            pe.oh.subsystem = h64.Subsystem;
            pe.oh.dll_chars = h64.DllCharacteristics;
            pe.oh.stack_reserve = h64.SizeOfStackReserve;
            pe.oh.stack_commit = h64.SizeOfStackCommit;
            pe.oh.heap_reserve = h64.SizeOfHeapReserve;
            pe.oh.heap_commit = h64.SizeOfHeapCommit;
            pe.oh.num_rva_sizes = h64.NumberOfRvaAndSizes;

            pe.checksum_off = opt_off + (uint32_t)offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);

            uint32_t avail = (uint32_t)((opt_sz - fixed_sz) / sizeof(IMAGE_DATA_DIRECTORY));
            pe.num_dirs = std::min({ pe.oh.num_rva_sizes, avail, (uint32_t)IMAGE_NUMBEROF_DIRECTORY_ENTRIES });
            for (uint32_t i = 0; i < pe.num_dirs; i++)
                read_at(pe, opt_off + fixed_sz + (size_t)i * sizeof(IMAGE_DATA_DIRECTORY), &pe.dirs[i]);

        } else if (magic == IMAGE_ROM_OPTIONAL_HDR_MAGIC) {
            pe.is_rom = true;
        } else {
            err = "unknown optional header magic";
            return false;
        }
    }

    // section table
    pe.sec_off = opt_off + opt_sz;
    uint64_t max_end = pe.oh.size_of_headers;
    uint64_t sec_table_end = (uint64_t)pe.sec_off + (uint64_t)pe.fh.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    if (sec_table_end > max_end) max_end = sec_table_end;

    pe.sections.reserve(pe.fh.NumberOfSections);
    for (uint16_t i = 0; i < pe.fh.NumberOfSections; i++) {
        IMAGE_SECTION_HEADER sh = {};
        if (!read_at(pe, pe.sec_off + (size_t)i * sizeof(sh), &sh))
            break;

        PeSection s;
        memcpy(s.name, sh.Name, 8);
        s.name[8] = '\0';
        s.virt_size = sh.Misc.VirtualSize;
        s.virt_addr = sh.VirtualAddress;
        s.raw_size = sh.SizeOfRawData;
        s.raw_ptr = sh.PointerToRawData;
        s.chars = sh.Characteristics;

        if (s.raw_size > 0 && s.raw_ptr < pe.size) {
            size_t avail = pe.size - s.raw_ptr;
            size_t len = s.raw_size < avail ? s.raw_size : avail;
            s.entropy = calc_entropy(pe.raw.data() + s.raw_ptr, len);
            uint64_t end = (uint64_t)s.raw_ptr + s.raw_size;
            if (end > max_end) max_end = end;
        }
        pe.sections.push_back(s);
    }

    if (max_end < pe.size) {
        pe.overlay_off = (uint32_t)max_end;
        pe.overlay_size = pe.size - (size_t)max_end;
    }

    pe.calc_checksum = calc_pe_checksum(pe);

    // rich header and data directory
    parse_rich_header(pe);
    parse_imports(pe);
    parse_delay_imports(pe);
    parse_exports(pe);
    parse_debug(pe);
    parse_tls(pe);
    parse_relocs(pe);
    parse_load_config(pe);
    parse_resources(pe);
    parse_security(pe);
    parse_clr(pe);

    return true;
}
