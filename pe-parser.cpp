// SPDX-License-Identifier: MIT
#include "pe_parser.h"
#include "pe_print.h"

#include <iostream>
#include <stdio.h>
#include <string.h>

static void print_usage(const char* exe) {
    std::cout << "usage: " << exe << " <pe_file> [options]\n\n"
              << "options:\n"
              << "  -a, --all        dump everything (no truncation)\n"
              << "  -h, --headers    DOS, COFF, Optional headers & data dirs\n"
              << "  -s, --sections   section table + entropy\n"
              << "  -i, --imports    full import & delay-load tables\n"
              << "  -e, --exports    full export table\n"
              << "  -d, --debug      debug directory / PDB info\n"
              << "  -r, --resources  resource summary + version info\n"
              << "  -t, --tls        TLS directory & callbacks\n"
              << "  --rich           Rich header\n"
              << "  --reloc          base relocations (full block list)\n"
              << "  --loadcfg        load config directory\n"
              << "  --sec            Authenticode / security certs\n"
              << "  --clr            .NET CLR header\n"
              << "  --no-color       disable colored output\n"
              << "  --help           show this help\n";
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    const char* file_path = nullptr;
    PrintOpts opts;

    for (int i = 1; i < argc; i++) {
        const char* a = argv[i];
        if (!strcmp(a, "--help") || !strcmp(a, "-?")) {
            print_usage(argv[0]);
            return 0;
        } else if (!strcmp(a, "-a") || !strcmp(a, "--all")) {
            opts.show_all = true;
        } else if (!strcmp(a, "-h") || !strcmp(a, "--headers")) {
            opts.headers = opts.filtered = true;
        } else if (!strcmp(a, "-s") || !strcmp(a, "--sections")) {
            opts.sections = opts.filtered = true;
        } else if (!strcmp(a, "-i") || !strcmp(a, "--imports")) {
            opts.imports = opts.filtered = true;
        } else if (!strcmp(a, "-e") || !strcmp(a, "--exports")) {
            opts.exports = opts.filtered = true;
        } else if (!strcmp(a, "-d") || !strcmp(a, "--debug")) {
            opts.debug = opts.filtered = true;
        } else if (!strcmp(a, "-r") || !strcmp(a, "--resources")) {
            opts.resources = opts.filtered = true;
        } else if (!strcmp(a, "-t") || !strcmp(a, "--tls")) {
            opts.tls = opts.filtered = true;
        } else if (!strcmp(a, "--rich")) {
            opts.rich = opts.filtered = true;
        } else if (!strcmp(a, "--reloc")) {
            opts.relocs = opts.filtered = true;
        } else if (!strcmp(a, "--loadcfg")) {
            opts.load_cfg = opts.filtered = true;
        } else if (!strcmp(a, "--sec")) {
            opts.security = opts.filtered = true;
        } else if (!strcmp(a, "--clr")) {
            opts.clr = opts.filtered = true;
        } else if (!strcmp(a, "--no-color")) {
            opts.no_color = true;
        } else if (a[0] == '-') {
            fprintf(stderr, "err: unknown option '%s'\n", a);
            return 1;
        } else {
            file_path = a;
        }
    }

    if (!file_path) {
        fprintf(stderr, "err: no input file\n");
        print_usage(argv[0]);
        return 1;
    }

    init_console_colors(opts.no_color);

    PeFile pe;
    std::string err;
    if (!load_pe(file_path, pe, err)) {
        fprintf(stderr, "[-] failed to parse '%s': %s\n", file_path, err.c_str());
        return 1;
    }

    print_pe(pe, opts);
    return 0;
}
