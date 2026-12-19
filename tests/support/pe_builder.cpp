// SPDX-License-Identifier: MIT
#include "pe_builder.hpp"

#include <algorithm>
#include <functional>
#include <map>
#include <stdexcept>

#include "peparser/pe_parser.hpp"
#include "peparser/pe_types.hpp"

namespace peparser::testing {
namespace {

constexpr std::uint32_t kFileAlignment = 0x200;
constexpr std::uint32_t kSectionAlignment = 0x1000;
constexpr std::uint32_t kLfanew = 0x80;

std::uint32_t align_up(std::uint64_t value, std::uint32_t alignment) {
    return static_cast<std::uint32_t>((value + alignment - 1) / alignment * alignment);
}

void put_string(std::vector<std::uint8_t>& buf, std::size_t offset, const std::string& s) {
    if (buf.size() < offset + s.size() + 1) {
        buf.resize(offset + s.size() + 1);
    }
    std::copy(s.begin(), s.end(), buf.begin() + static_cast<std::ptrdiff_t>(offset));
    buf[offset + s.size()] = 0;
}

struct DirectoryEntry {
    std::size_t index;
    std::uint32_t rva;
    std::uint32_t size;
};

struct GeneratedSection {
    std::string name;
    std::uint32_t characteristics;
    // Produces the section contents given its RVA and file offset, and may
    // register data directories.
    std::function<std::vector<std::uint8_t>(std::uint32_t rva, std::uint32_t raw, std::vector<DirectoryEntry>&)>
        generate;
    std::uint32_t virtual_size = 0;
};

std::vector<std::uint8_t> build_imports(const std::vector<ImportSpec>& imports, bool plus, std::uint32_t rva,
                                        std::vector<DirectoryEntry>& dirs) {
    const std::size_t thunk = plus ? 8 : 4;
    const std::size_t desc_size = (imports.size() + 1) * 20;
    std::vector<std::size_t> ilt_offsets;
    std::vector<std::size_t> iat_offsets;
    std::size_t pos = desc_size;
    for (const auto& imp : imports) {
        const std::size_t entries = imp.functions.size() + imp.ordinals.size() + 1;
        ilt_offsets.push_back(pos);
        pos += entries * thunk;
        iat_offsets.push_back(pos);
        pos += entries * thunk;
    }
    std::vector<std::uint8_t> buf(pos, 0);
    std::size_t iat_begin = iat_offsets.empty() ? 0 : iat_offsets.front();
    std::size_t iat_end = 0;

    for (std::size_t m = 0; m < imports.size(); ++m) {
        const auto& imp = imports[m];
        std::size_t slot = 0;
        auto write_thunk = [&](std::uint64_t value) {
            for (const std::size_t base : {ilt_offsets[m], iat_offsets[m]}) {
                if (plus) {
                    put_u64(buf, base + slot * thunk, value);
                } else {
                    put_u32(buf, base + slot * thunk, static_cast<std::uint32_t>(value));
                }
            }
            ++slot;
        };
        for (const auto& fn : imp.functions) {
            std::size_t at = buf.size();
            if (at % 2 != 0) {
                buf.push_back(0);
                ++at;
            }
            buf.resize(at + 2);  // hint = 0
            put_string(buf, at + 2, fn);
            write_thunk(rva + at);
        }
        for (const auto ord : imp.ordinals) {
            write_thunk((plus ? (1ULL << 63U) : (1ULL << 31U)) | ord);
        }
        iat_end = iat_offsets[m] + (slot + 1) * thunk;
        const std::size_t name_at = buf.size();
        put_string(buf, name_at, imp.dll);

        const std::size_t d = m * 20;
        put_u32(buf, d + 0, rva + static_cast<std::uint32_t>(ilt_offsets[m]));
        put_u32(buf, d + 12, rva + static_cast<std::uint32_t>(name_at));
        put_u32(buf, d + 16, rva + static_cast<std::uint32_t>(iat_offsets[m]));
    }
    dirs.push_back({static_cast<std::size_t>(DirectoryIndex::Import), rva, static_cast<std::uint32_t>(desc_size)});
    if (iat_end > iat_begin) {
        dirs.push_back({static_cast<std::size_t>(DirectoryIndex::Iat), rva + static_cast<std::uint32_t>(iat_begin),
                        static_cast<std::uint32_t>(iat_end - iat_begin)});
    }
    return buf;
}

std::vector<std::uint8_t> build_exports(const ExportSpec& spec, std::uint32_t rva, std::uint32_t default_rva,
                                        std::uint32_t timestamp, std::vector<DirectoryEntry>& dirs) {
    const std::size_t n = spec.symbols.size();
    std::vector<std::size_t> named;
    for (std::size_t i = 0; i < n; ++i) {
        if (!spec.symbols[i].name.empty()) {
            named.push_back(i);
        }
    }
    std::sort(named.begin(), named.end(),
              [&](std::size_t a, std::size_t b) { return spec.symbols[a].name < spec.symbols[b].name; });

    const std::size_t eat = 40;
    const std::size_t enpt = eat + n * 4;
    const std::size_t eot = enpt + named.size() * 4;
    std::vector<std::uint8_t> buf(eot + named.size() * 2, 0);

    const std::size_t dll_name_at = buf.size();
    put_string(buf, dll_name_at, spec.dll_name);
    for (std::size_t k = 0; k < named.size(); ++k) {
        const std::size_t at = buf.size();
        put_string(buf, at, spec.symbols[named[k]].name);
        put_u32(buf, enpt + k * 4, rva + static_cast<std::uint32_t>(at));
        put_u16(buf, eot + k * 2, static_cast<std::uint16_t>(named[k]));
    }
    for (std::size_t i = 0; i < n; ++i) {
        const auto& sym = spec.symbols[i];
        std::uint32_t target = sym.rva != 0 ? sym.rva : default_rva;
        if (!sym.forwarder.empty()) {
            const std::size_t at = buf.size();
            put_string(buf, at, sym.forwarder);
            target = rva + static_cast<std::uint32_t>(at);
        }
        put_u32(buf, eat + i * 4, target);
    }
    put_u32(buf, 4, timestamp);
    put_u32(buf, 12, rva + static_cast<std::uint32_t>(dll_name_at));
    put_u32(buf, 16, spec.ordinal_base);
    put_u32(buf, 20, static_cast<std::uint32_t>(n));
    put_u32(buf, 24, static_cast<std::uint32_t>(named.size()));
    put_u32(buf, 28, rva + static_cast<std::uint32_t>(eat));
    put_u32(buf, 32, rva + static_cast<std::uint32_t>(enpt));
    put_u32(buf, 36, rva + static_cast<std::uint32_t>(eot));
    dirs.push_back({static_cast<std::size_t>(DirectoryIndex::Export), rva, static_cast<std::uint32_t>(buf.size())});
    return buf;
}

std::vector<std::uint8_t> build_resources(const std::vector<ResourceSpec>& resources, std::uint32_t rva,
                                          std::vector<DirectoryEntry>& dirs) {
    // Group resources by type, named entries first as the format requires.
    std::map<std::uint32_t, std::vector<std::size_t>> by_type;
    for (std::size_t i = 0; i < resources.size(); ++i) {
        by_type[resources[i].type_id].push_back(i);
    }
    for (auto& [type, list] : by_type) {
        std::stable_partition(list.begin(), list.end(), [&](std::size_t i) { return !resources[i].name.empty(); });
    }

    const std::size_t root = 0;
    std::size_t pos = 16 + by_type.size() * 8;
    std::map<std::uint32_t, std::size_t> type_dir;
    for (const auto& [type, list] : by_type) {
        type_dir[type] = pos;
        pos += 16 + list.size() * 8;
    }
    std::vector<std::size_t> lang_dir(resources.size());
    for (std::size_t i = 0; i < resources.size(); ++i) {
        lang_dir[i] = pos;
        pos += 16 + 8;
    }
    std::vector<std::size_t> data_entry(resources.size());
    for (std::size_t i = 0; i < resources.size(); ++i) {
        data_entry[i] = pos;
        pos += 16;
    }
    std::vector<std::uint8_t> buf(pos, 0);

    auto dir_header = [&](std::size_t at, std::size_t named, std::size_t ids) {
        put_u16(buf, at + 12, static_cast<std::uint16_t>(named));
        put_u16(buf, at + 14, static_cast<std::uint16_t>(ids));
    };
    dir_header(root, 0, by_type.size());
    std::size_t t = 0;
    for (const auto& [type, list] : by_type) {
        put_u32(buf, root + 16 + t * 8, type);
        put_u32(buf, root + 16 + t * 8 + 4, 0x80000000U | static_cast<std::uint32_t>(type_dir[type]));
        ++t;
        const auto named = static_cast<std::size_t>(
            std::count_if(list.begin(), list.end(), [&](std::size_t i) { return !resources[i].name.empty(); }));
        dir_header(type_dir[type], named, list.size() - named);
        for (std::size_t k = 0; k < list.size(); ++k) {
            const auto& res = resources[list[k]];
            std::uint32_t name_field = res.name_id;
            if (!res.name.empty()) {
                if (buf.size() % 2 != 0)
                    buf.push_back(0);
                const std::size_t at = buf.size();
                buf.resize(at + 2 + res.name.size() * 2, 0);
                put_u16(buf, at, static_cast<std::uint16_t>(res.name.size()));
                for (std::size_t c = 0; c < res.name.size(); ++c) {
                    buf[at + 2 + c * 2] = static_cast<std::uint8_t>(res.name[c]);
                }
                name_field = 0x80000000U | static_cast<std::uint32_t>(at);
            }
            const std::size_t entry = type_dir[type] + 16 + k * 8;
            put_u32(buf, entry, name_field);
            put_u32(buf, entry + 4, 0x80000000U | static_cast<std::uint32_t>(lang_dir[list[k]]));
        }
    }
    for (std::size_t i = 0; i < resources.size(); ++i) {
        dir_header(lang_dir[i], 0, 1);
        put_u32(buf, lang_dir[i] + 16, resources[i].language);
        put_u32(buf, lang_dir[i] + 20, static_cast<std::uint32_t>(data_entry[i]));
        while (buf.size() % 4 != 0) buf.push_back(0);
        const std::size_t at = buf.size();
        buf.insert(buf.end(), resources[i].data.begin(), resources[i].data.end());
        put_u32(buf, data_entry[i], rva + static_cast<std::uint32_t>(at));
        put_u32(buf, data_entry[i] + 4, static_cast<std::uint32_t>(resources[i].data.size()));
        put_u32(buf, data_entry[i] + 8, 0);
    }
    dirs.push_back({static_cast<std::size_t>(DirectoryIndex::Resource), rva, static_cast<std::uint32_t>(buf.size())});
    return buf;
}

std::vector<std::uint8_t> build_debug(const std::string& pdb, std::uint32_t rva, std::uint32_t raw,
                                      std::uint32_t timestamp, std::vector<DirectoryEntry>& dirs) {
    std::vector<std::uint8_t> buf(28, 0);
    const std::size_t cv = buf.size();
    buf.insert(buf.end(), {'R', 'S', 'D', 'S'});
    for (std::uint8_t i = 0; i < 16; ++i) {
        buf.push_back(static_cast<std::uint8_t>(0x10 + i));  // Deterministic GUID.
    }
    buf.resize(buf.size() + 4);
    put_u32(buf, cv + 20, 1);  // Age
    put_string(buf, cv + 24, pdb);
    const auto cv_size = static_cast<std::uint32_t>(buf.size() - cv);

    put_u32(buf, 4, timestamp);
    put_u32(buf, 12, 2);  // IMAGE_DEBUG_TYPE_CODEVIEW
    put_u32(buf, 16, cv_size);
    put_u32(buf, 20, rva + static_cast<std::uint32_t>(cv));
    put_u32(buf, 24, raw + static_cast<std::uint32_t>(cv));
    dirs.push_back({static_cast<std::size_t>(DirectoryIndex::Debug), rva, 28});
    return buf;
}

}  // namespace

void put_u16(std::vector<std::uint8_t>& buf, std::size_t offset, std::uint16_t value) {
    if (buf.size() < offset + 2)
        buf.resize(offset + 2);
    buf[offset] = static_cast<std::uint8_t>(value);
    buf[offset + 1] = static_cast<std::uint8_t>(value >> 8U);
}

void put_u32(std::vector<std::uint8_t>& buf, std::size_t offset, std::uint32_t value) {
    if (buf.size() < offset + 4)
        buf.resize(offset + 4);
    for (std::size_t i = 0; i < 4; ++i) buf[offset + i] = static_cast<std::uint8_t>(value >> (8U * i));
}

void put_u64(std::vector<std::uint8_t>& buf, std::size_t offset, std::uint64_t value) {
    if (buf.size() < offset + 8)
        buf.resize(offset + 8);
    for (std::size_t i = 0; i < 8; ++i) buf[offset + i] = static_cast<std::uint8_t>(value >> (8U * i));
}

std::uint32_t get_u32(const std::vector<std::uint8_t>& buf, std::size_t offset) {
    if (offset + 4 > buf.size())
        throw std::out_of_range("get_u32");
    std::uint32_t v = 0;
    for (std::size_t i = 0; i < 4; ++i) v |= static_cast<std::uint32_t>(buf[offset + i]) << (8U * i);
    return v;
}

HeaderOffsets locate_headers(const std::vector<std::uint8_t>& image) {
    HeaderOffsets h{};
    h.e_lfanew = get_u32(image, 0x3C);
    h.coff = h.e_lfanew + 4;
    h.optional = h.coff + 20;
    const std::size_t size_of_optional = image[h.coff + 16] | (static_cast<std::size_t>(image[h.coff + 17]) << 8U);
    h.section_table = h.optional + size_of_optional;
    return h;
}

std::size_t data_directory_offset(const std::vector<std::uint8_t>& image, std::size_t index) {
    const auto h = locate_headers(image);
    const bool plus = image[h.optional] == 0x0B && image[h.optional + 1] == 0x02;
    return h.optional + (plus ? 112 : 96) + index * 8;
}

std::vector<std::uint8_t> PeBuilder::build() const {
    const bool plus = pe32_plus;
    const std::uint16_t opt_size = plus ? 240 : 224;

    std::vector<GeneratedSection> layout;
    for (const auto& s : sections) {
        layout.push_back({s.name, s.characteristics,
                          [data = s.data](std::uint32_t, std::uint32_t, std::vector<DirectoryEntry>&) { return data; },
                          s.virtual_size});
    }
    const std::uint32_t first_rva = kSectionAlignment;
    if (pdb_path) {
        layout.push_back({".rdata", scn::kCntInitializedData | scn::kMemRead,
                          [&](std::uint32_t rva, std::uint32_t raw, std::vector<DirectoryEntry>& d) {
                              return build_debug(*pdb_path, rva, raw, timestamp, d);
                          }});
    }
    if (!imports.empty()) {
        layout.push_back({".idata", scn::kCntInitializedData | scn::kMemRead | scn::kMemWrite,
                          [&](std::uint32_t rva, std::uint32_t, std::vector<DirectoryEntry>& d) {
                              return build_imports(imports, plus, rva, d);
                          }});
    }
    if (exports) {
        layout.push_back({".edata", scn::kCntInitializedData | scn::kMemRead,
                          [&](std::uint32_t rva, std::uint32_t, std::vector<DirectoryEntry>& d) {
                              return build_exports(*exports, rva, first_rva, timestamp, d);
                          }});
    }
    if (!resources.empty()) {
        layout.push_back({".rsrc", scn::kCntInitializedData | scn::kMemRead,
                          [&](std::uint32_t rva, std::uint32_t, std::vector<DirectoryEntry>& d) {
                              return build_resources(resources, rva, d);
                          }});
    }

    const std::size_t headers_end = kLfanew + 4 + 20 + opt_size + layout.size() * 40;
    const std::uint32_t size_of_headers = align_up(headers_end, kFileAlignment);

    struct Placed {
        std::uint32_t rva, raw, vsize;
        std::vector<std::uint8_t> data;
    };
    std::vector<Placed> placed;
    std::vector<DirectoryEntry> dirs;
    std::uint32_t rva = first_rva;
    std::uint32_t raw = size_of_headers;
    std::uint32_t size_of_code = 0;
    std::uint32_t size_of_init = 0;
    for (const auto& g : layout) {
        auto data = g.generate(rva, raw, dirs);
        const std::uint32_t vsize =
            g.virtual_size != 0 ? g.virtual_size : std::max<std::uint32_t>(1, static_cast<std::uint32_t>(data.size()));
        const std::uint32_t raw_size = align_up(data.size(), kFileAlignment);
        data.resize(raw_size, 0);
        if ((g.characteristics & scn::kCntCode) != 0)
            size_of_code += raw_size;
        if ((g.characteristics & scn::kCntInitializedData) != 0)
            size_of_init += raw_size;
        placed.push_back({rva, raw_size == 0 ? 0 : raw, vsize, std::move(data)});
        rva += align_up(vsize, kSectionAlignment);
        raw += raw_size;
    }
    const std::uint32_t size_of_image = rva;

    std::vector<std::uint8_t> img(size_of_headers, 0);
    // DOS header and a tiny DOS stub message.
    put_u16(img, 0, kDosMagic);
    put_u16(img, 2, 0x90);
    put_u16(img, 4, 3);
    put_u16(img, 8, 4);
    put_u16(img, 0x0C, 0xFFFF);
    put_u16(img, 0x10, 0xB8);
    put_u16(img, 0x18, 0x40);
    put_u32(img, 0x3C, kLfanew);
    put_string(img, 0x40, "This program cannot be run in DOS mode.");

    const std::size_t coff = kLfanew + 4;
    put_u32(img, kLfanew, kPeSignature);
    put_u16(img, coff, machine != 0 ? machine : (plus ? 0x8664 : 0x014C));
    put_u16(img, coff + 2, static_cast<std::uint16_t>(layout.size()));
    put_u32(img, coff + 4, timestamp);
    std::uint16_t chars =
        characteristics.value_or(static_cast<std::uint16_t>(coff::kExecutableImage | (plus ? 0x0020 : 0x0100)));
    if (is_dll)
        chars = static_cast<std::uint16_t>(chars | coff::kDll);
    put_u16(img, coff + 16, opt_size);
    put_u16(img, coff + 18, chars);

    const std::size_t o = coff + 20;
    put_u16(img, o, plus ? kPe32PlusMagic : kPe32Magic);
    img[o + 2] = 14;  // Linker 14.38
    img[o + 3] = 38;
    put_u32(img, o + 4, size_of_code);
    put_u32(img, o + 8, size_of_init);
    const std::uint32_t ep = entry_point.value_or(placed.empty() ? 0 : placed.front().rva);
    put_u32(img, o + 16, ep);
    put_u32(img, o + 20, placed.empty() ? 0 : placed.front().rva);
    if (plus) {
        put_u64(img, o + 24, is_dll ? 0x180000000ULL : 0x140000000ULL);
    } else {
        put_u32(img, o + 24, 0);  // BaseOfData
        put_u32(img, o + 28, is_dll ? 0x10000000U : 0x00400000U);
    }
    put_u32(img, o + 32, kSectionAlignment);
    put_u32(img, o + 36, kFileAlignment);
    put_u16(img, o + 40, 6);  // OS 6.0
    put_u16(img, o + 48, 6);  // Subsystem 6.0
    put_u32(img, o + 56, size_of_image);
    put_u32(img, o + 60, size_of_headers);
    put_u16(img, o + 68, subsystem);
    put_u16(img, o + 70,
            dll_characteristics.value_or(static_cast<std::uint16_t>(0x0040 | 0x0100 | (plus ? 0x0020 : 0))));
    const std::size_t sizes = o + 72;
    if (plus) {
        put_u64(img, sizes, 0x100000);
        put_u64(img, sizes + 8, 0x1000);
        put_u64(img, sizes + 16, 0x100000);
        put_u64(img, sizes + 24, 0x1000);
        put_u32(img, sizes + 36, 16);
    } else {
        put_u32(img, sizes, 0x100000);
        put_u32(img, sizes + 4, 0x1000);
        put_u32(img, sizes + 8, 0x100000);
        put_u32(img, sizes + 12, 0x1000);
        put_u32(img, sizes + 20, 16);
    }
    const std::size_t dir_base = o + (plus ? 112 : 96);
    for (const auto& d : dirs) {
        put_u32(img, dir_base + d.index * 8, d.rva);
        put_u32(img, dir_base + d.index * 8 + 4, d.size);
    }

    const std::size_t table = o + opt_size;
    for (std::size_t i = 0; i < layout.size(); ++i) {
        const std::size_t h = table + i * 40;
        for (std::size_t c = 0; c < 8 && c < layout[i].name.size(); ++c) {
            img[h + c] = static_cast<std::uint8_t>(layout[i].name[c]);
        }
        put_u32(img, h + 8, placed[i].vsize);
        put_u32(img, h + 12, placed[i].rva);
        put_u32(img, h + 16, static_cast<std::uint32_t>(placed[i].data.size()));
        put_u32(img, h + 20, placed[i].raw);
        put_u32(img, h + 36, layout[i].characteristics);
    }

    for (const auto& p : placed) {
        img.insert(img.end(), p.data.begin(), p.data.end());
    }
    img.insert(img.end(), overlay.begin(), overlay.end());

    if (!certificate.empty()) {
        while (img.size() % 8 != 0) img.push_back(0);
        const auto offset = static_cast<std::uint32_t>(img.size());
        const auto length = static_cast<std::uint32_t>(8 + certificate.size());
        std::vector<std::uint8_t> entry(8, 0);
        put_u32(entry, 0, length);
        put_u16(entry, 4, 0x0200);  // WIN_CERT_REVISION_2_0
        put_u16(entry, 6, 0x0002);  // WIN_CERT_TYPE_PKCS_SIGNED_DATA
        entry.insert(entry.end(), certificate.begin(), certificate.end());
        while (entry.size() % 8 != 0) entry.push_back(0);
        img.insert(img.end(), entry.begin(), entry.end());
        const std::size_t sec = dir_base + static_cast<std::size_t>(DirectoryIndex::Security) * 8;
        put_u32(img, sec, offset);
        put_u32(img, sec + 4, static_cast<std::uint32_t>(entry.size()));
    }

    if (fix_checksum) {
        put_u32(img, o + 64, compute_pe_checksum(img, o + 64));
    }
    return img;
}

PeBuilder default_builder(bool pe32_plus) {
    PeBuilder b;
    b.pe32_plus = pe32_plus;
    std::vector<std::uint8_t> code = {0x48, 0x83, 0xEC, 0x28, 0x31, 0xC9, 0x48, 0x83, 0xC4, 0x28, 0xC3};
    if (!pe32_plus) {
        code = {0x55, 0x89, 0xE5, 0x31, 0xC0, 0x5D, 0xC3};
    }
    b.sections.push_back({".text", scn::kCntCode | scn::kMemExecute | scn::kMemRead, code, 0});
    const std::string message = "Hello from a synthetic PE test image";
    std::vector<std::uint8_t> data(message.begin(), message.end());
    data.push_back(0);
    b.sections.push_back({".data", scn::kCntInitializedData | scn::kMemRead | scn::kMemWrite, data, 0});
    b.imports.push_back({"KERNEL32.dll", {"ExitProcess", "GetStdHandle", "WriteFile"}, {}});
    b.pdb_path = "C:\\build\\sample\\sample.pdb";
    b.fix_checksum = true;
    return b;
}

}  // namespace peparser::testing
