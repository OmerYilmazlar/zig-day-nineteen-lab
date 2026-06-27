const std = @import("std");

const Section = struct {
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
};

const Capability = struct {
    name: []const u8,
    weight: usize,
    hits: usize,
};

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    const args = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, args);

    if (args.len < 2) {
        printUsage();
        return;
    }

    const file_path = args[1];
    if (std.mem.eql(u8, file_path, "-h") or std.mem.eql(u8, file_path, "--help")) {
        printUsage();
        return;
    }

    try classify(file_path, allocator);
}

fn printUsage() void {
    const usage =
        \\apiclass - API Capability Classifier
        \\
        \\Usage: apiclass <pe_file>
        \\
        \\Examples:
        \\  apiclass sample.exe
        \\  apiclass C:\\Windows\\System32\\notepad.exe
        \\
    ;
    std.debug.print("{s}", .{usage});
}

fn classify(file_path: []const u8, allocator: std.mem.Allocator) !void {
    const file = std.fs.cwd().openFile(file_path, .{}) catch |err| {
        std.debug.print("Error opening file: {}\n", .{err});
        return;
    };
    defer file.close();

    const size = (try file.stat()).size;
    const data = try file.readToEndAlloc(allocator, size);
    defer allocator.free(data);

    const pe = try parsePe(data, allocator);
    defer allocator.free(pe.sections);

    std.debug.print("\n=== API Capability Classifier ===\n", .{});
    std.debug.print("File:      {s}\n", .{file_path});
    std.debug.print("Type:      {s}\n", .{if (pe.is_pe32_plus) "PE32+ (x64)" else "PE32 (x86)"});
    std.debug.print("Sections:  {d}\n\n", .{pe.section_count});

    var caps = [_]Capability{
        .{ .name = "Injection", .weight = 25, .hits = 0 },
        .{ .name = "Network", .weight = 15, .hits = 0 },
        .{ .name = "Crypto", .weight = 10, .hits = 0 },
        .{ .name = "Persistence", .weight = 15, .hits = 0 },
        .{ .name = "AntiDebug", .weight = 15, .hits = 0 },
        .{ .name = "Recon", .weight = 8, .hits = 0 },
    };

    const import_rva = pe.import_rva;
    if (import_rva == 0) {
        std.debug.print("No import table found.\n", .{});
        return;
    }

    const import_off = rvaToOffset(import_rva, pe.sections) orelse {
        std.debug.print("Could not map import RVA.\n", .{});
        return;
    };

    var dll_count: usize = 0;
    var func_count: usize = 0;

    var idx: usize = 0;
    while (idx < 4096) : (idx += 1) {
        const d_off = import_off + idx * 20;
        if (d_off + 20 > data.len) break;

        const oft = try readU32(data, d_off);
        const tds = try readU32(data, d_off + 4);
        const fwd = try readU32(data, d_off + 8);
        const name_rva = try readU32(data, d_off + 12);
        const ft = try readU32(data, d_off + 16);

        if (oft == 0 and tds == 0 and fwd == 0 and name_rva == 0 and ft == 0) break;
        dll_count += 1;

        const thunk_rva = if (oft != 0) oft else ft;
        const thunk_off = rvaToOffset(thunk_rva, pe.sections) orelse continue;
        const thunk_size: usize = if (pe.is_pe32_plus) 8 else 4;
        const ordinal_flag: u64 = if (pe.is_pe32_plus) (@as(u64, 1) << 63) else (@as(u64, 1) << 31);

        var t: usize = 0;
        while (t < 10000) : (t += 1) {
            const e_off = thunk_off + t * thunk_size;
            if (e_off + thunk_size > data.len) break;

            const entry_val: u64 = if (pe.is_pe32_plus)
                try readU64(data, e_off)
            else
                @as(u64, try readU32(data, e_off));

            if (entry_val == 0) break;
            if ((entry_val & ordinal_flag) != 0) continue;

            const ibn_rva: u32 = if (pe.is_pe32_plus)
                @as(u32, @intCast(entry_val & 0x7FFF_FFFF_FFFF_FFFF))
            else
                @as(u32, @intCast(entry_val & 0x7FFF_FFFF));

            const ibn_off = rvaToOffset(ibn_rva, pe.sections) orelse continue;
            if (ibn_off + 2 > data.len) continue;

            const fn_name = readCString(data, ibn_off + 2, 256);
            classifyApi(fn_name, &caps);
            func_count += 1;
        }
    }

    const thresholds = [_]usize{ 2, 3, 2, 3, 2, 3 };
    var score: usize = 0;
    var triggered = [_]bool{false} ** 6;
    for (caps, 0..) |c, i| {
        if (c.hits >= thresholds[i]) {
            score += c.weight;
            triggered[i] = true;
        }
    }
    if (score > 100) score = 100;

    const verdict: []const u8 = if (score >= 70)
        "HIGH"
    else if (score >= 40)
        "MEDIUM"
    else if (score >= 15)
        "LOW"
    else
        "MINIMAL";

    std.debug.print("Imports:   {d} DLL(s), {d} API(s)\n\n", .{ dll_count, func_count });
    std.debug.print("Capability      Hits  Weight  Triggered\n", .{});
    std.debug.print("--------------  ----  ------  ---------\n", .{});
    for (caps, 0..) |c, i| {
        std.debug.print("{s: <14}  {d: >4}  {d: >6}  {s}\n", .{
            c.name,
            c.hits,
            c.weight,
            if (triggered[i]) "yes" else "no",
        });
    }

    std.debug.print("\nRisk Score: {d}/100\n", .{score});
    std.debug.print("Verdict:    {s}\n", .{verdict});
}

fn classifyApi(api: []const u8, caps: *[6]Capability) void {
    if (containsAny(api, &[_][]const u8{
        "VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext", "OpenProcess",
    })) {
        caps[0].hits += 1;
    }

    if (containsAny(api, &[_][]const u8{
        "WSAStartup", "connect", "send", "recv", "InternetOpen", "InternetConnect", "HttpOpenRequest", "URLDownloadToFile", "WinHttpOpen",
    })) {
        caps[1].hits += 1;
    }

    if (containsAny(api, &[_][]const u8{
        "Crypt", "BCrypt", "Aes", "RtlEncrypt", "SystemFunction", "CryptAcquireContext", "CryptEncrypt",
    })) {
        caps[2].hits += 1;
    }

    if (containsAny(api, &[_][]const u8{
        "RegCreateKey", "RegSetValue", "CreateService", "StartService", "ChangeServiceConfig", "RegOpenKey", "RegSetKeyValue",
    })) {
        caps[3].hits += 1;
    }

    if (containsAny(api, &[_][]const u8{
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugString", "FindWindow",
    })) {
        caps[4].hits += 1;
    }

    if (containsAny(api, &[_][]const u8{
        "GetUserName", "GetComputerName", "GetAdaptersInfo", "NetWkstaGetInfo", "GetSystemInfo", "EnumProcesses", "GetVolumeInformation",
    })) {
        caps[5].hits += 1;
    }
}

fn containsAny(s: []const u8, needles: []const []const u8) bool {
    for (needles) |n| {
        if (containsIgnoreCase(s, n)) return true;
    }
    return false;
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (haystack.len < needle.len) return false;

    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

const ParsedPe = struct {
    is_pe32_plus: bool,
    section_count: u16,
    import_rva: u32,
    sections: []Section,
};

fn parsePe(data: []const u8, allocator: std.mem.Allocator) !ParsedPe {
    if (data.len < 0x100) return error.InvalidPe;
    if (data[0] != 'M' or data[1] != 'Z') return error.InvalidPe;

    const pe_off = @as(usize, @intCast(try readU32(data, 0x3C)));
    if (pe_off + 4 > data.len or !std.mem.eql(u8, data[pe_off .. pe_off + 4], "PE\x00\x00")) {
        return error.InvalidPe;
    }

    const coff_off = pe_off + 4;
    const section_count = try readU16(data, coff_off + 2);
    const opt_size = @as(usize, @intCast(try readU16(data, coff_off + 16)));
    const opt_off = coff_off + 20;

    if (opt_off + opt_size > data.len) return error.InvalidPe;

    const magic = try readU16(data, opt_off);
    const is_pe32_plus = magic == 0x20B;
    if (magic != 0x10B and magic != 0x20B) return error.InvalidPe;

    const dd_off = if (is_pe32_plus) opt_off + 0x70 else opt_off + 0x60;
    if (dd_off + 16 * 8 > data.len) return error.InvalidPe;
    const import_rva = try readU32(data, dd_off + 8);

    const sec_count = @as(usize, @intCast(section_count));
    const sec_off = opt_off + opt_size;
    if (sec_off + sec_count * 40 > data.len) return error.InvalidPe;

    var sections = try allocator.alloc(Section, sec_count);
    var i: usize = 0;
    while (i < sec_count) : (i += 1) {
        const off = sec_off + i * 40;
        sections[i] = .{
            .virtual_size = try readU32(data, off + 8),
            .virtual_address = try readU32(data, off + 12),
            .size_of_raw_data = try readU32(data, off + 16),
            .pointer_to_raw_data = try readU32(data, off + 20),
        };
    }

    return .{
        .is_pe32_plus = is_pe32_plus,
        .section_count = section_count,
        .import_rva = import_rva,
        .sections = sections,
    };
}

fn rvaToOffset(rva: u32, sections: []const Section) ?usize {
    for (sections) |sec| {
        const start = sec.virtual_address;
        const span = if (sec.virtual_size > sec.size_of_raw_data) sec.virtual_size else sec.size_of_raw_data;
        const end = start + span;

        if (rva >= start and rva < end) {
            const delta = rva - start;
            if (delta >= sec.size_of_raw_data) return null;
            return @as(usize, @intCast(sec.pointer_to_raw_data + delta));
        }
    }
    return null;
}

fn readCString(data: []const u8, off: usize, max_len: usize) []const u8 {
    if (off >= data.len) return "";
    const end_limit = @min(data.len, off + max_len);
    var i: usize = off;
    while (i < end_limit and data[i] != 0) : (i += 1) {}
    return data[off..i];
}

fn readU16(data: []const u8, off: usize) !u16 {
    if (off + 2 > data.len) return error.OutOfBounds;
    return @as(u16, data[off]) | (@as(u16, data[off + 1]) << 8);
}

fn readU32(data: []const u8, off: usize) !u32 {
    if (off + 4 > data.len) return error.OutOfBounds;
    return @as(u32, data[off]) |
        (@as(u32, data[off + 1]) << 8) |
        (@as(u32, data[off + 2]) << 16) |
        (@as(u32, data[off + 3]) << 24);
}

fn readU64(data: []const u8, off: usize) !u64 {
    if (off + 8 > data.len) return error.OutOfBounds;
    return @as(u64, data[off]) |
        (@as(u64, data[off + 1]) << 8) |
        (@as(u64, data[off + 2]) << 16) |
        (@as(u64, data[off + 3]) << 24) |
        (@as(u64, data[off + 4]) << 32) |
        (@as(u64, data[off + 5]) << 40) |
        (@as(u64, data[off + 6]) << 48) |
        (@as(u64, data[off + 7]) << 56);
}
