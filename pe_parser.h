// SPDX-License-Identifier: MIT
#pragma once

#include "pe_types.h"
#include <string>

bool load_pe(const char* path, PeFile& pe, std::string& err);

bool rva_to_off(const PeFile& pe, uint32_t rva, uint32_t* out_off);
const PeSection* find_section_by_rva(const PeFile& pe, uint32_t rva);
const char* get_file_type_str(const PeFile& pe);
