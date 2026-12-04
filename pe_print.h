// SPDX-License-Identifier: MIT
#pragma once

#include "pe_types.h"

struct PrintOpts {
    bool show_all = false;
    bool filtered = false;
    bool no_color = false;

    bool headers   = false;
    bool rich      = false;
    bool sections  = false;
    bool imports   = false;
    bool exports   = false;
    bool debug     = false;
    bool tls       = false;
    bool relocs    = false;
    bool load_cfg  = false;
    bool resources = false;
    bool security  = false;
    bool clr       = false;
};

void init_console_colors(bool force_off);
void print_pe(const PeFile& pe, const PrintOpts& opts);
