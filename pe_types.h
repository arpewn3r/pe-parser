// SPDX-License-Identifier: MIT
#pragma once

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <Windows.h>

#include <stdint.h>
#include <string>
#include <vector>

struct PeOptHeader {
    uint16_t magic = 0;
    uint8_t  major_linker = 0;
    uint8_t  minor_linker = 0;
    uint32_t size_of_code = 0;
    uint32_t size_of_init_data = 0;
    uint32_t size_of_uninit_data = 0;
    uint32_t entry_point = 0;
    uint32_t base_of_code = 0;
    uint32_t base_of_data = 0; // pe32 only
    uint64_t image_base = 0;
    uint32_t sec_align = 0;
    uint32_t file_align = 0;
    uint16_t major_os = 0;
    uint16_t minor_os = 0;
    uint16_t major_img = 0;
    uint16_t minor_img = 0;
    uint16_t major_subsys = 0;
    uint16_t minor_subsys = 0;
    uint32_t size_of_image = 0;
    uint32_t size_of_headers = 0;
    uint32_t checksum = 0;
    uint16_t subsystem = 0;
    uint16_t dll_chars = 0;
    uint64_t stack_reserve = 0;
    uint64_t stack_commit = 0;
    uint64_t heap_reserve = 0;
    uint64_t heap_commit = 0;
    uint32_t num_rva_sizes = 0;
};

struct PeSection {
    char     name[9] = {};
    uint32_t virt_size = 0;
    uint32_t virt_addr = 0;
    uint32_t raw_size = 0;
    uint32_t raw_ptr = 0;
    uint32_t chars = 0;
    double   entropy = 0.0;
};

struct RichEntry {
    uint16_t prod_id = 0;
    uint16_t build_id = 0;
    uint32_t count = 0;
};

struct RichInfo {
    bool present = false;
    uint32_t xor_key = 0;
    uint32_t offset = 0;
    std::vector<RichEntry> entries;
};

struct ImportFunc {
    bool     by_ordinal = false;
    uint16_t ordinal = 0;
    uint16_t hint = 0;
    std::string name;
};

struct ImportDll {
    std::string name;
    uint32_t timestamp = 0;
    uint32_t oft = 0;
    uint32_t ft = 0;
    std::vector<ImportFunc> funcs;
};

struct ExportFunc {
    uint32_t ordinal = 0;
    uint32_t rva = 0;
    bool     has_name = false;
    bool     is_forwarded = false;
    std::string name;
    std::string forwarder;
};

struct ExportInfo {
    bool     present = false;
    std::string dll_name;
    uint32_t timestamp = 0;
    uint32_t ord_base = 0;
    uint32_t num_funcs = 0;
    uint32_t num_names = 0;
    std::vector<ExportFunc> funcs;
};

struct DebugEntry {
    uint32_t type = 0;
    uint32_t timestamp = 0;
    uint32_t size = 0;
    uint32_t rva = 0;
    uint32_t raw_ptr = 0;
    // CodeView RSDS / NB10
    bool     has_pdb = false;
    uint8_t  guid[16] = {};
    uint32_t age = 0;
    std::string pdb_path;
};

struct TlsInfo {
    bool     present = false;
    uint64_t start_raw = 0;
    uint64_t end_raw = 0;
    uint64_t addr_index = 0;
    uint64_t addr_callbacks = 0;
    uint32_t size_zero_fill = 0;
    uint32_t chars = 0;
    std::vector<uint64_t> callbacks;
};

struct RelocBlock {
    uint32_t page_rva = 0;
    uint32_t count = 0;
};

struct RelocInfo {
    bool     present = false;
    uint32_t total_entries = 0;
    std::vector<RelocBlock> blocks;
};

struct LoadConfigInfo {
    bool     present = false;
    uint32_t size = 0;
    uint32_t timestamp = 0;
    uint64_t sec_cookie = 0;
    uint64_t se_handler_table = 0;
    uint64_t se_handler_count = 0;
    uint64_t guard_cf_check = 0;
    uint32_t guard_flags = 0;
};

struct ResTypeSummary {
    bool     is_named = false;
    uint32_t id = 0;
    std::string name;
    uint32_t count = 0;
    uint64_t total_bytes = 0;
};

struct ResourceInfo {
    bool     present = false;
    uint32_t total_entries = 0;
    std::vector<ResTypeSummary> types;
    bool     has_version = false;
    uint16_t file_ver[4] = {};
    uint16_t prod_ver[4] = {};
};

struct SecurityCert {
    uint32_t length = 0;
    uint16_t revision = 0;
    uint16_t cert_type = 0;
    uint32_t file_off = 0;
};

struct SecurityInfo {
    bool present = false;
    uint32_t raw_off = 0;
    uint32_t size = 0;
    std::vector<SecurityCert> certs;
};

struct ClrInfo {
    bool     present = false;
    uint16_t major_rt = 0;
    uint16_t minor_rt = 0;
    uint32_t meta_rva = 0;
    uint32_t meta_size = 0;
    uint32_t flags = 0;
    uint32_t entry_token = 0;
};

struct PeFile {
    std::string path;
    std::vector<uint8_t> raw;
    size_t   size = 0;

    bool     is_64 = false;
    bool     is_rom = false;
    uint32_t nt_off = 0;
    uint32_t sec_off = 0;
    uint32_t checksum_off = 0;
    uint32_t calc_checksum = 0;

    uint32_t overlay_off = 0;
    size_t   overlay_size = 0;

    IMAGE_DOS_HEADER  dos = {};
    IMAGE_FILE_HEADER fh = {};
    PeOptHeader       oh = {};

    IMAGE_DATA_DIRECTORY dirs[IMAGE_NUMBEROF_DIRECTORY_ENTRIES] = {};
    uint32_t num_dirs = 0;

    std::vector<PeSection> sections;
    RichInfo       rich;
    std::vector<ImportDll> imports;
    std::vector<ImportDll> delay_imports;
    ExportInfo     exports;
    std::vector<DebugEntry> debug;
    TlsInfo        tls;
    RelocInfo      relocs;
    LoadConfigInfo load_cfg;
    ResourceInfo   resources;
    SecurityInfo   security;
    ClrInfo        clr;
};
