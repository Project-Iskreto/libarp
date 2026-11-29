const std = @import("std");
const header = @import("header");
const packer = @import("packer");
const unpacker = @import("unpacker");
const checksum = @import("checksum");
const signature = @import("signature");

const Sha256 = std.crypto.hash.sha2.Sha256;

const allocator = std.heap.smp_allocator;

var threaded: std.Io.Threaded = blk: {
    var t = std.Io.Threaded.init_single_threaded;
    t.allocator = std.heap.page_allocator;
    break :blk t;
};

fn io() std.Io {
    return threaded.io();
}

fn pathSlice(path: [*:0]const u8) []const u8 {
    return std.mem.span(path);
}

fn openRead(path: [*:0]const u8) !std.Io.File {
    return std.Io.Dir.cwd().openFile(io(), pathSlice(path), .{}) catch return error.OpenFailed;
}

fn createWrite(path: [*:0]const u8) !std.Io.File {
    return std.Io.Dir.cwd().createFile(io(), pathSlice(path), .{}) catch return error.OpenFailed;
}

fn closeFile(f: std.Io.File) void {
    f.close(io());
}

fn deletePath(path: [*:0]const u8) void {
    std.Io.Dir.cwd().deleteFile(io(), pathSlice(path)) catch {};
}

fn fileLength(f: std.Io.File) !u64 {
    return f.length(io()) catch return error.IOFailed;
}

fn readExactAt(f: std.Io.File, buf: []u8, offset: u64) !void {
    const n = f.readPositionalAll(io(), buf, offset) catch return error.IOFailed;
    if (n != buf.len) return error.Truncated;
}

fn writeAllAt(f: std.Io.File, bytes: []const u8, offset: u64) !void {
    f.writePositionalAll(io(), bytes, offset) catch return error.IOFailed;
}

pub const Err = enum(c_int) {
    ok = 0,
    bad_arg = 1,
    info_too_large = 2,
    overflow = 3,
    buffer_too_small = 4,
    bad_magic = 5,
    bad_version = 6,
    truncated = 7,
    open_failed = 8,
    io_failed = 9,
    nonzero_reserved = 10,
    bad_checksum = 11,
    bad_signature = 12,
    unsigned = 13,
    untrusted_key = 14,
    data_offset_mismatch = 15,
    sig_size_bad = 16,
    sig_out_of_bounds = 17,
    already_signed = 18,
    hooks_offset_bad = 19,
    hooks_out_of_bounds = 20,
    unknown = 99,
};

pub const CHeader = extern struct {
    version: u16,
    info_size: u32,
    data_offset: u64,
    hooks_offset: u64,
    sig_offset: u64,
    sig_size: u32,
    checksum: [8]u8,
    reserved: [18]u8,
};

pub const CPackage = struct {
    mm: std.Io.File.MemoryMap,
    file: std.Io.File,
    bytes: [*]u8,
    len: usize,
    header: CHeader,
    data_off: usize,
    data_len: usize,
    hooks_off: usize,
    hooks_len: usize,
    sig_off: usize,
    sig_len: u32,
};

pub const CVerifyStatus = enum(c_int) {
    unsigned = 0,
    invalid = 1,
    valid = 2,
};

fn codeOf(e: anyerror) Err {
    return switch (e) {
        error.BadArg => .bad_arg,
        error.InfoTooLarge => .info_too_large,
        error.Overflow => .overflow,
        error.BufferTooSmall => .buffer_too_small,
        error.BadMagic => .bad_magic,
        error.UnsupportedVersion => .bad_version,
        error.Truncated => .truncated,
        error.OpenFailed => .open_failed,
        error.IOFailed => .io_failed,
        error.ReservedNonZero => .nonzero_reserved,
        error.DataOffsetMismatch => .data_offset_mismatch,
        error.SigSizeBad => .sig_size_bad,
        error.SigOutOfBounds => .sig_out_of_bounds,
        error.BadChecksum => .bad_checksum,
        error.BadSignature => .bad_signature,
        error.Unsigned => .unsigned,
        error.UntrustedKey => .untrusted_key,
        error.AlreadySigned => .already_signed,
        error.HooksOffsetBad => .hooks_offset_bad,
        error.HooksOutOfBounds => .hooks_out_of_bounds,
        error.OutOfMemory => .overflow,
        else => .unknown,
    };
}

fn computeTotal(info_len: usize, data_len: usize, hooks_len: usize) !usize {
    if (info_len > std.math.maxInt(u32)) return error.InfoTooLarge;
    const data_offset: u64 = header.HeaderSize + info_len;
    var total = std.math.add(u64, data_offset, data_len) catch return error.Overflow;
    total = std.math.add(u64, total, hooks_len) catch return error.Overflow;
    if (total > std.math.maxInt(usize)) return error.Overflow;
    return @intCast(total);
}

export fn arp_pack_size(info_len: usize, data_len: usize) usize {
    return computeTotal(info_len, data_len, 0) catch 0;
}

export fn arp_pack_size_ex(info_len: usize, data_len: usize, hooks_len: usize) usize {
    return computeTotal(info_len, data_len, hooks_len) catch 0;
}

export fn arp_pack_mem(
    info: ?[*]const u8,
    info_len: usize,
    data: ?[*]const u8,
    data_len: usize,
    out: ?[*]u8,
    out_cap: usize,
) Err {
    const ip = info orelse return .bad_arg;
    const dp = data orelse return .bad_arg;
    const op = out orelse return .bad_arg;
    packMemInternal(ip[0..info_len], dp[0..data_len], &.{}, op[0..out_cap], true) catch |e| return codeOf(e);
    return .ok;
}

export fn arp_pack_mem_ex(
    info: ?[*]const u8,
    info_len: usize,
    data: ?[*]const u8,
    data_len: usize,
    hooks: ?[*]const u8,
    hooks_len: usize,
    out: ?[*]u8,
    out_cap: usize,
    opts: ?*const CPackOpts,
) Err {
    const ip = info orelse return .bad_arg;
    const dp = data orelse return .bad_arg;
    const op = out orelse return .bad_arg;
    const hooks_slice: []const u8 = if (hooks) |hp| hp[0..hooks_len] else &.{};
    packMemInternal(ip[0..info_len], dp[0..data_len], hooks_slice, op[0..out_cap], optWriteChecksum(opts)) catch |e| return codeOf(e);
    return .ok;
}

fn packMemInternal(info: []const u8, data: []const u8, hooks: []const u8, out: []u8, write_checksum: bool) !void {
    const total = try computeTotal(info.len, data.len, hooks.len);
    if (out.len < total) return error.BufferTooSmall;
    var w = std.Io.Writer.fixed(out[0..total]);
    _ = try packer.write(&w, info, data, hooks, .{ .write_checksum = write_checksum });
}

export fn arp_pack_stream(
    out_path: [*:0]const u8,
    info: ?[*]const u8,
    info_len: usize,
    data_path: [*:0]const u8,
) Err {
    const ip = info orelse return .bad_arg;
    packStreamInternal(out_path, ip[0..info_len], data_path, null, true) catch |e| return codeOf(e);
    return .ok;
}

pub const CPackOpts = extern struct {
    abi_version: u32,
    write_checksum: u32,
    reserved: [6]u32,
};

fn optWriteChecksum(opts: ?*const CPackOpts) bool {
    const o = opts orelse return true;
    if (o.abi_version != 1) return true;
    return o.write_checksum != 0;
}

export fn arp_pack_stream_ex(
    out_path: [*:0]const u8,
    info: ?[*]const u8,
    info_len: usize,
    data_path: [*:0]const u8,
    hooks_path: ?[*:0]const u8,
    opts: ?*const CPackOpts,
) Err {
    const ip = info orelse return .bad_arg;
    packStreamInternal(out_path, ip[0..info_len], data_path, hooks_path, optWriteChecksum(opts)) catch |e| return codeOf(e);
    return .ok;
}

fn packStreamInternal(out_path: [*:0]const u8, info: []const u8, data_path: [*:0]const u8, hooks_path: ?[*:0]const u8, write_checksum: bool) !void {
    if (info.len > std.math.maxInt(u32)) return error.InfoTooLarge;

    const fin = try openRead(data_path);
    defer closeFile(fin);
    const data_size = try fileLength(fin);

    const hooks_file: ?std.Io.File = if (hooks_path) |hp| try openRead(hp) else null;
    defer if (hooks_file) |hf| closeFile(hf);
    const hooks_size: u64 = if (hooks_file) |hf| try fileLength(hf) else 0;

    const data_offset: u64 = header.HeaderSize + info.len;
    const h = header.Header{
        .version = 1,
        .info_size = @intCast(info.len),
        .data_offset = data_offset,
        .hooks_offset = if (hooks_size == 0) 0 else data_offset + data_size,
        .sig_offset = 0,
        .sig_size = 0,
        .checksum = @splat(0),
        .reserved = @splat(0),
    };

    const fout = try createWrite(out_path);
    defer closeFile(fout);

    var out_off: u64 = 0;
    const hdr_bytes = h.serialize();
    try writeAllAt(fout, &hdr_bytes, out_off);
    out_off += hdr_bytes.len;
    if (info.len > 0) {
        try writeAllAt(fout, info, out_off);
        out_off += @intCast(info.len);
    }

    var sha = Sha256.init(.{});
    if (write_checksum) sha.update(info);

    try streamFile(fin, fout, &out_off, &sha, write_checksum);
    if (hooks_file) |hf| try streamFile(hf, fout, &out_off, &sha, write_checksum);

    if (!write_checksum) return;
    const got = sha.finalResult();
    try writeAllAt(fout, got[0..8], 38);
}

fn streamFile(fin: std.Io.File, fout: std.Io.File, out_off: *u64, sha: *Sha256, hash: bool) !void {
    var buf: [64 * 1024]u8 = undefined;
    var in_off: u64 = 0;
    while (true) {
        const n = fin.readPositional(io(), &.{buf[0..]}, in_off) catch return error.IOFailed;
        if (n == 0) return;
        try writeAllAt(fout, buf[0..n], out_off.*);
        out_off.* += @intCast(n);
        if (hash) sha.update(buf[0..n]);
        in_off += @intCast(n);
    }
}

export fn arp_header_parse(
    bytes: ?[*]const u8,
    bytes_len: usize,
    out: ?*CHeader,
) Err {
    const b = bytes orelse return .bad_arg;
    const o = out orelse return .bad_arg;
    if (bytes_len < header.HeaderSize) return .truncated;

    var arr: [header.HeaderSize]u8 = undefined;
    @memcpy(&arr, b[0..header.HeaderSize]);
    const h = header.Header.parse(arr) catch |e| return codeOf(e);
    h.validateFormat() catch |e| return codeOf(e);

    o.* = .{
        .version = h.version,
        .info_size = h.info_size,
        .data_offset = h.data_offset,
        .hooks_offset = h.hooks_offset,
        .sig_offset = h.sig_offset,
        .sig_size = h.sig_size,
        .checksum = h.checksum,
        .reserved = h.reserved,
    };
    return .ok;
}

export fn arp_open(path: [*:0]const u8, out: ?*?*CPackage) Err {
    const o = out orelse return .bad_arg;
    o.* = null;
    const pkg = openInternal(path) catch |e| return codeOf(e);
    o.* = pkg;
    return .ok;
}

fn openInternal(path: [*:0]const u8) !*CPackage {
    const file = try openRead(path);
    errdefer closeFile(file);

    const len_u64 = try fileLength(file);
    if (len_u64 < header.HeaderSize) return error.Truncated;
    if (len_u64 > std.math.maxInt(usize)) return error.Overflow;
    const len: usize = @intCast(len_u64);

    var mm = std.Io.File.MemoryMap.create(io(), file, .{
        .len = len,
        .protection = .{ .read = true },
        .populate = false,
    }) catch return error.IOFailed;
    errdefer mm.destroy(io());

    const bytes: [*]u8 = @ptrCast(mm.memory.ptr);
    const buf = bytes[0..len];
    const h = try header.parseChecked(buf, len_u64);
    const data_off: usize = @intCast(h.data_offset);
    const content_end: usize = @intCast(h.contentEnd(len_u64));
    const data_end: usize = if (h.hooks_offset != 0) @intCast(h.hooks_offset) else content_end;

    const pkg = allocator.create(CPackage) catch return error.Overflow;
    pkg.* = .{
        .mm = mm,
        .file = file,
        .bytes = bytes,
        .len = len,
        .header = .{
            .version = h.version,
            .info_size = h.info_size,
            .data_offset = h.data_offset,
            .hooks_offset = h.hooks_offset,
            .sig_offset = h.sig_offset,
            .sig_size = h.sig_size,
            .checksum = h.checksum,
            .reserved = h.reserved,
        },
        .data_off = data_off,
        .data_len = data_end - data_off,
        .hooks_off = if (h.hooks_offset != 0) data_end else 0,
        .hooks_len = if (h.hooks_offset != 0) content_end - data_end else 0,
        .sig_off = if (h.sig_size != 0) @intCast(h.sig_offset) else 0,
        .sig_len = h.sig_size,
    };
    return pkg;
}

export fn arp_free(pkg: ?*CPackage) void {
    const p = pkg orelse return;
    p.mm.destroy(io());
    closeFile(p.file);
    allocator.destroy(p);
}

export fn arp_package_header(pkg: ?*const CPackage) ?*const CHeader {
    const p = pkg orelse return null;
    return &p.header;
}

export fn arp_package_info(pkg: ?*const CPackage, len: ?*usize) ?[*]const u8 {
    const p = pkg orelse return null;
    if (len) |l| l.* = p.header.info_size;
    return p.bytes + header.HeaderSize;
}

export fn arp_package_data(pkg: ?*const CPackage, len: ?*usize) ?[*]const u8 {
    const p = pkg orelse return null;
    if (len) |l| l.* = p.data_len;
    return p.bytes + p.data_off;
}

export fn arp_package_hooks(pkg: ?*const CPackage, len: ?*usize) ?[*]const u8 {
    const p = pkg orelse return null;
    if (p.hooks_len == 0) {
        if (len) |l| l.* = 0;
        return null;
    }
    if (len) |l| l.* = p.hooks_len;
    return p.bytes + p.hooks_off;
}

export fn arp_package_signature(pkg: ?*const CPackage, len: ?*usize) ?[*]const u8 {
    const p = pkg orelse return null;
    if (p.sig_len == 0) {
        if (len) |l| l.* = 0;
        return null;
    }
    if (len) |l| l.* = p.sig_len;
    return p.bytes + p.sig_off;
}

export fn arp_check_checksum(pkg: ?*CPackage) Err {
    const p = pkg orelse return .bad_arg;
    const buf = p.bytes[0..p.len];
    const info = buf[header.HeaderSize .. header.HeaderSize + p.header.info_size];
    const data = buf[p.data_off .. p.data_off + p.data_len];
    const hooks = if (p.hooks_len != 0) buf[p.hooks_off .. p.hooks_off + p.hooks_len] else buf[0..0];
    if (!checksum.matches(p.header.checksum, info, data, hooks)) {
        return .bad_checksum;
    }
    return .ok;
}

export fn arp_package_key_id(pkg: ?*const CPackage, out: ?*[8]u8) Err {
    const p = pkg orelse return .bad_arg;
    const o = out orelse return .bad_arg;
    if (p.sig_len == 0) return .unsigned;
    const blob = signature.parse(p.bytes[p.sig_off .. p.sig_off + p.sig_len]) catch
        return .bad_signature;
    o.* = blob.key_id;
    return .ok;
}

fn toStatus(s: signature.VerifyStatus) CVerifyStatus {
    return switch (s) {
        .unsigned => .unsigned,
        .invalid => .invalid,
        .valid => .valid,
    };
}

export fn arp_verify_pkg(pkg: ?*CPackage, status: ?*CVerifyStatus, out_key_id: ?*[8]u8) Err {
    const p = pkg orelse return .bad_arg;
    const st = status orelse return .bad_arg;
    const r = signature.verify(p.bytes[0..p.len]);
    st.* = toStatus(r.status);
    if (out_key_id) |k| k.* = r.key_id orelse @splat(0);
    return .ok;
}

export fn arp_verify_mem(bytes: ?[*]const u8, len: usize, status: ?*CVerifyStatus, out_key_id: ?*[8]u8) Err {
    const b = bytes orelse return .bad_arg;
    const st = status orelse return .bad_arg;
    if (len < header.HeaderSize) return .truncated;
    const r = signature.verify(b[0..len]);
    st.* = toStatus(r.status);
    if (out_key_id) |k| k.* = r.key_id orelse @splat(0);
    return .ok;
}

export fn arp_verify_file(path: [*:0]const u8, trusted_dir: ?[*:0]const u8) Err {
    return verifyFileStreaming(path, trusted_dir) catch |e| return codeOf(e);
}

fn verifyFileStreaming(path: [*:0]const u8, trusted_dir: ?[*:0]const u8) !Err {
    const f = try openRead(path);
    defer closeFile(f);

    const file_size = try fileLength(f);

    var hdr_bytes: [header.HeaderSize]u8 = undefined;
    try readExactAt(f, &hdr_bytes, 0);
    const h = try header.parseChecked(&hdr_bytes, file_size);

    if (h.sig_size == 0) return .unsigned;

    var blob: [header.SignatureSize]u8 = undefined;
    try readExactAt(f, &blob, h.sig_offset);

    var sv = switch (signature.beginStream(&blob)) {
        .status => |st| return policy(toStatus(st), @splat(0), trusted_dir),
        .ready => |v| v,
    };

    var buf: [64 * 1024]u8 = undefined;
    var remaining: u64 = h.sig_offset;
    var off: u64 = 0;
    while (remaining > 0) {
        const want: usize = @intCast(@min(remaining, buf.len));
        const n = f.readPositional(io(), &.{buf[0..want]}, off) catch return error.IOFailed;
        if (n == 0) return error.Truncated;
        sv.update(buf[0..n]);
        remaining -= @intCast(n);
        off += @intCast(n);
    }

    const res = sv.finish();
    return policy(toStatus(res.status), res.key_id orelse @splat(0), trusted_dir);
}

fn policy(st: CVerifyStatus, kid: [8]u8, trusted_dir: ?[*:0]const u8) Err {
    return switch (st) {
        .unsigned => .unsigned,
        .invalid => .bad_signature,
        .valid => blk: {
            if (trusted_dir) |dir| {
                if (!keyInDir(dir, kid)) break :blk .untrusted_key;
            }
            break :blk .ok;
        },
    };
}

fn keyInDir(dir: [*:0]const u8, key_id: [8]u8) bool {
    var buf: [4096]u8 = undefined;
    const d = pathSlice(dir);
    if (d.len + 17 > buf.len) return false;
    @memcpy(buf[0..d.len], d);
    buf[d.len] = '/';
    const hex = std.fmt.bytesToHex(key_id, .lower);
    @memcpy(buf[d.len + 1 ..][0..16], &hex);
    const f = std.Io.Dir.cwd().openFile(io(), buf[0 .. d.len + 17], .{}) catch return false;
    closeFile(f);
    return true;
}

export fn arp_verify_detached(
    blob: ?[*]const u8,
    blob_len: usize,
    data: ?[*]const u8,
    data_len: usize,
    trusted_dir: ?[*:0]const u8,
) Err {
    const b = blob orelse return .bad_arg;
    const d = data orelse return .bad_arg;
    const r = signature.verifyDetached(b[0..blob_len], d[0..data_len]);
    return switch (r.status) {
        .unsigned, .invalid => .bad_signature,
        .valid => blk: {
            if (trusted_dir) |dir| {
                if (!keyInDir(dir, r.key_id orelse @splat(0))) break :blk .untrusted_key;
            }
            break :blk .ok;
        },
    };
}

export fn arp_sign_file(path: [*:0]const u8, seed: ?[*]const u8) Err {
    const s = seed orelse return .bad_arg;
    signFileInternal(path, s[0..32].*) catch |e| return codeOf(e);
    return .ok;
}

fn signFileInternal(path: [*:0]const u8, seed: [32]u8) !void {
    const input = try readPathBytes(path, allocator);
    defer allocator.free(input);
    const signed_bytes = try signature.sign(allocator, input, seed);
    defer allocator.free(signed_bytes);
    try writePathBytes(path, signed_bytes);
}

export fn arp_sign_mem(
    in: ?[*]const u8,
    in_len: usize,
    out: ?[*]u8,
    out_cap: usize,
    out_len: ?*usize,
    seed: ?[*]const u8,
) Err {
    const ip = in orelse return .bad_arg;
    const op = out orelse return .bad_arg;
    const ol = out_len orelse return .bad_arg;
    const s = seed orelse return .bad_arg;
    signMemInternal(ip[0..in_len], op[0..out_cap], s[0..32].*, ol) catch |e| return codeOf(e);
    return .ok;
}

fn signMemInternal(input: []const u8, out: []u8, seed: [32]u8, out_len: *usize) !void {
    const signed_bytes = try signature.sign(allocator, input, seed);
    defer allocator.free(signed_bytes);
    if (out.len < signed_bytes.len) return error.BufferTooSmall;
    @memcpy(out[0..signed_bytes.len], signed_bytes);
    out_len.* = signed_bytes.len;
}

export fn arp_unpack_stream(
    arp_path: [*:0]const u8,
    data_out_path: [*:0]const u8,
) Err {
    unpackStreamInternal(arp_path, data_out_path) catch |e| return codeOf(e);
    return .ok;
}

fn unpackStreamInternal(arp_path: [*:0]const u8, data_out_path: [*:0]const u8) !void {
    const fin = try openRead(arp_path);
    defer closeFile(fin);

    const file_size = try fileLength(fin);

    var hdr_bytes: [header.HeaderSize]u8 = undefined;
    try readExactAt(fin, &hdr_bytes, 0);
    const h = try header.Header.parse(hdr_bytes);
    try h.validateFormat();
    try h.validateBounds(file_size);

    const fout = try createWrite(data_out_path);
    defer closeFile(fout);

    var sha = Sha256.init(.{});
    var buf: [64 * 1024]u8 = undefined;

    var in_off: u64 = header.HeaderSize;
    var skip: u64 = h.data_offset - header.HeaderSize;
    while (skip > 0) {
        const want: usize = @intCast(@min(skip, buf.len));
        const n = fin.readPositional(io(), &.{buf[0..want]}, in_off) catch return error.IOFailed;
        if (n == 0) return error.Truncated;
        sha.update(buf[0..n]);
        skip -= @intCast(n);
        in_off += @intCast(n);
    }

    const data_len: ?u64 = if (h.hooks_offset != 0)
        h.hooks_offset - h.data_offset
    else if (h.sig_size != 0)
        h.sig_offset - h.data_offset
    else
        null;
    try pipeExact(fin, fout, &in_off, &sha, data_len);

    if (h.hooks_offset != 0) {
        const hooks_len: ?u64 = if (h.sig_size != 0) h.sig_offset - h.hooks_offset else null;
        try pipeExact(fin, null, &in_off, &sha, hooks_len);
    }

    if (!checksum.isZero(h.checksum)) {
        const got = sha.finalResult();
        if (!std.mem.eql(u8, &h.checksum, got[0..8])) return error.BadChecksum;
    }
}

fn pipeExact(fin: std.Io.File, fout: ?std.Io.File, in_off: *u64, sha: *Sha256, len: ?u64) !void {
    var buf: [64 * 1024]u8 = undefined;
    if (len) |n| {
        var remaining = n;
        while (remaining > 0) {
            const want: usize = @intCast(@min(remaining, buf.len));
            const r = fin.readPositional(io(), &.{buf[0..want]}, in_off.*) catch return error.IOFailed;
            if (r == 0) return error.Truncated;
            if (fout) |fo| fo.writeStreamingAll(io(), buf[0..r]) catch return error.IOFailed;
            sha.update(buf[0..r]);
            in_off.* += @intCast(r);
            remaining -= @intCast(r);
        }
    } else {
        while (true) {
            const r = fin.readPositional(io(), &.{buf[0..]}, in_off.*) catch return error.IOFailed;
            if (r == 0) return;
            if (fout) |fo| fo.writeStreamingAll(io(), buf[0..r]) catch return error.IOFailed;
            sha.update(buf[0..r]);
            in_off.* += @intCast(r);
        }
    }
}

fn writePathBytes(path: [*:0]const u8, bytes: []const u8) !void {
    const f = try createWrite(path);
    defer closeFile(f);
    if (bytes.len == 0) return;
    try writeAllAt(f, bytes, 0);
}

fn readPathBytes(path: [*:0]const u8, alloc: std.mem.Allocator) ![]u8 {
    const f = try openRead(path);
    defer closeFile(f);
    const end = try fileLength(f);
    if (end > std.math.maxInt(usize)) return error.Overflow;
    const buf = try alloc.alloc(u8, @intCast(end));
    errdefer alloc.free(buf);
    try readExactAt(f, buf, 0);
    return buf;
}

fn validHeader() header.Header {
    return .{
        .version = 1,
        .info_size = 18,
        .data_offset = 82,
        .hooks_offset = 0,
        .sig_offset = 0,
        .sig_size = 0,
        .checksum = @splat(0),
        .reserved = @splat(0),
    };
}

test "cabi arp_pack_mem roundtrip" {
    const info = "name = \"demo\"\n";
    const data = "payload-bytes";

    const total = arp_pack_size(info.len, data.len);
    try std.testing.expectEqual(@as(usize, 64 + info.len + data.len), total);

    const out = try std.testing.allocator.alloc(u8, total);
    defer std.testing.allocator.free(out);

    const rc = arp_pack_mem(info.ptr, info.len, data.ptr, data.len, out.ptr, out.len);
    try std.testing.expectEqual(Err.ok, rc);

    var r = std.Io.Reader.fixed(out);
    const data_out = try std.testing.allocator.alloc(u8, data.len);
    defer std.testing.allocator.free(data_out);
    var w = std.Io.Writer.fixed(data_out);
    const res = try unpacker.read(std.testing.allocator, &w, &r);
    defer std.testing.allocator.free(res.info);

    try std.testing.expectEqualSlices(u8, info, res.info);
    try std.testing.expectEqualSlices(u8, data, data_out);
}

test "cabi arp_pack_stream writes valid arp" {
    const data_path = "zlibarp_cabi_data.bin";
    const out_path = "zlibarp_cabi_out.arp";
    defer deletePath(data_path);
    defer deletePath(out_path);

    const info = "name = \"demo\"\n";
    const data = "stream-payload-bytes";
    try writePathBytes(data_path, data);

    const rc = arp_pack_stream(out_path, info.ptr, info.len, data_path);
    try std.testing.expectEqual(Err.ok, rc);

    const whole = try readPathBytes(out_path, std.testing.allocator);
    defer std.testing.allocator.free(whole);

    try std.testing.expectEqual(@as(usize, 64 + info.len + data.len), whole.len);
    try std.testing.expectEqualSlices(u8, &header.Magic, whole[0..4]);
    try std.testing.expectEqualSlices(u8, info, whole[64 .. 64 + info.len]);
    try std.testing.expectEqualSlices(u8, data, whole[64 + info.len ..]);
}

test "cabi arp_header_parse validates" {
    const h = validHeader();
    const bytes = h.serialize();
    var ch: CHeader = undefined;
    try std.testing.expectEqual(Err.ok, arp_header_parse(&bytes, bytes.len, &ch));
    try std.testing.expectEqual(@as(u16, 1), ch.version);
    try std.testing.expectEqual(@as(u32, 18), ch.info_size);
    try std.testing.expectEqual(@as(u64, 82), ch.data_offset);

    var short: [10]u8 = undefined;
    try std.testing.expectEqual(Err.truncated, arp_header_parse(&short, short.len, &ch));

    var garbage: [64]u8 = @splat('X');
    try std.testing.expectEqual(Err.bad_magic, arp_header_parse(&garbage, garbage.len, &ch));

    var bad_ver = h;
    bad_ver.version = 2;
    const bv_bytes = bad_ver.serialize();
    try std.testing.expectEqual(Err.bad_version, arp_header_parse(&bv_bytes, bv_bytes.len, &ch));

    try std.testing.expectEqual(Err.bad_arg, arp_header_parse(null, 0, &ch));
}

test "cabi arp_header_parse rejects nonzero reserved" {
    var h = validHeader();
    h.reserved[0] = 1;
    const bytes = h.serialize();
    var ch: CHeader = undefined;
    try std.testing.expectEqual(Err.nonzero_reserved, arp_header_parse(&bytes, bytes.len, &ch));
}

test "cabi arp_unpack_stream extracts data" {
    const data_path = "zlibarp_cabi_in_data.bin";
    const arp_path = "zlibarp_cabi_src.arp";
    const out_path = "zlibarp_cabi_out_data.bin";
    defer deletePath(data_path);
    defer deletePath(arp_path);
    defer deletePath(out_path);

    const info = "name = \"demo\"\n";
    const data = "stream-payload-bytes";
    try writePathBytes(data_path, data);

    try std.testing.expectEqual(Err.ok, arp_pack_stream(arp_path, info.ptr, info.len, data_path));
    try std.testing.expectEqual(Err.ok, arp_unpack_stream(arp_path, out_path));

    const extracted = try readPathBytes(out_path, std.testing.allocator);
    defer std.testing.allocator.free(extracted);
    try std.testing.expectEqualSlices(u8, data, extracted);
}

test "cabi read side errors" {
    const garbage_path = "zlibarp_cabi_bad.arp";
    defer deletePath(garbage_path);
    var garbage: [64]u8 = @splat('X');
    try writePathBytes(garbage_path, &garbage);
    try std.testing.expectEqual(Err.bad_magic, arp_unpack_stream(garbage_path, "zlibarp_cabi_never.bin"));

    try std.testing.expectEqual(Err.open_failed, arp_unpack_stream("zlibarp_cabi_missing.arp", "zlibarp_cabi_never.bin"));
}

test "cabi pack error cases" {
    try std.testing.expectEqual(@as(usize, 0), arp_pack_size(std.math.maxInt(u32) + 1, 0));
    var buf: [64]u8 = undefined;
    try std.testing.expectEqual(Err.buffer_too_small, arp_pack_mem("a", 1, "b", 1, &buf, buf.len));
}
