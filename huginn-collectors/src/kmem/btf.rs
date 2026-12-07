//! Minimal BTF reader: enough to find struct member offsets, array lengths and
//! enum values by name, so the walkers never hard-code a kernel struct layout.
//!
//! Format: include/uapi/linux/btf.h. Module BTF (`/sys/kernel/btf/<mod>`) is split
//! BTF: its type ids continue after vmlinux's and its string offsets continue
//! after vmlinux's string section, so it is parsed against the vmlinux `Btf`.

use std::collections::HashMap;

const BTF_MAGIC: u16 = 0xeb9f;

const KIND_INT: u32 = 1;
const KIND_PTR: u32 = 2;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_FWD: u32 = 7;
const KIND_TYPEDEF: u32 = 8;
const KIND_VOLATILE: u32 = 9;
const KIND_CONST: u32 = 10;
const KIND_RESTRICT: u32 = 11;
const KIND_FUNC: u32 = 12;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_FLOAT: u32 = 16;
const KIND_DECL_TAG: u32 = 17;
const KIND_TYPE_TAG: u32 = 18;
const KIND_ENUM64: u32 = 19;

#[derive(Debug, Clone)]
pub struct Member {
    pub name: String,
    pub type_id: u32,
    /// Offset from the start of the enclosing struct, in bits.
    pub bit_offset: u32,
    /// Non-zero for bitfields.
    pub bitfield_size: u32,
}

#[derive(Debug, Clone)]
enum Kind {
    Int,
    Ptr,
    Array {
        elem: u32,
        len: u32,
    },
    Struct {
        members: Vec<Member>,
    },
    Enum {
        values: Vec<(String, i64)>,
    },
    /// typedef, volatile, const, restrict, type_tag: all point at another type.
    Alias,
    Other,
}

#[derive(Debug, Clone)]
struct Type {
    name: String,
    kind: Kind,
    /// Size in bytes for int/struct/union/enum/float; target type id for ptr and aliases.
    size_or_type: u32,
}

#[derive(Debug)]
pub struct Btf {
    /// Indexed by type id - `first_id`; for vmlinux id 0 is void.
    types: Vec<Type>,
    by_name: HashMap<String, Vec<u32>>,
    /// vmlinux, for module (split) BTF.
    base: Option<&'static Btf>,
    first_id: u32,
    strs: Vec<u8>,
}

#[derive(Debug)]
pub enum BtfError {
    Malformed(&'static str),
    NoType(String),
    NoMember(String, String),
}

impl std::fmt::Display for BtfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BtfError::Malformed(what) => write!(f, "malformed BTF: {what}"),
            BtfError::NoType(t) => write!(f, "BTF has no type {t}"),
            BtfError::NoMember(t, m) => write!(f, "BTF: {t} has no member {m}"),
        }
    }
}

impl std::error::Error for BtfError {}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn u32(&mut self) -> Result<u32, BtfError> {
        let b = self
            .buf
            .get(self.pos..self.pos + 4)
            .ok_or(BtfError::Malformed("truncated type section"))?;
        self.pos += 4;
        Ok(u32::from_le_bytes(b.try_into().unwrap()))
    }
}

fn le_u32(b: &[u8], off: usize) -> Result<u32, BtfError> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
        .ok_or(BtfError::Malformed("truncated header"))
}

impl Btf {
    pub fn parse(data: &[u8]) -> Result<Btf, BtfError> {
        Self::parse_with(data, None)
    }

    /// Module BTF, whose type ids and strings continue vmlinux's.
    pub fn parse_split(data: &[u8], base: &'static Btf) -> Result<Btf, BtfError> {
        Self::parse_with(data, Some(base))
    }

    fn parse_with(data: &[u8], base: Option<&'static Btf>) -> Result<Btf, BtfError> {
        let magic = data
            .get(0..2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .ok_or(BtfError::Malformed("empty"))?;
        if magic != BTF_MAGIC {
            return Err(BtfError::Malformed("bad magic (not little-endian BTF)"));
        }
        let hdr_len = le_u32(data, 4)? as usize;
        let type_off = le_u32(data, 8)? as usize;
        let type_len = le_u32(data, 12)? as usize;
        let str_off = le_u32(data, 16)? as usize;
        let str_len = le_u32(data, 20)? as usize;
        let types_buf = data
            .get(hdr_len + type_off..hdr_len + type_off + type_len)
            .ok_or(BtfError::Malformed("type section out of bounds"))?;
        let strs = data
            .get(hdr_len + str_off..hdr_len + str_off + str_len)
            .ok_or(BtfError::Malformed("string section out of bounds"))?;
        let base_strs = base.map_or(0, |b| b.strs.len());
        let name = |off: u32| -> String {
            let off = off as usize;
            let s = match base {
                Some(b) if off < base_strs => &b.strs[off..],
                _ => strs.get(off - base_strs..).unwrap_or(&[]),
            };
            let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
            String::from_utf8_lossy(&s[..end]).into_owned()
        };

        let first_id = base.map_or(0, Btf::count);
        let mut types = Vec::new();
        if base.is_none() {
            types.push(Type {
                name: String::new(),
                kind: Kind::Other,
                size_or_type: 0,
            });
        }
        let mut r = Reader {
            buf: types_buf,
            pos: 0,
        };
        while r.pos < types_buf.len() {
            let name_off = r.u32()?;
            let info = r.u32()?;
            let size_or_type = r.u32()?;
            let vlen = info & 0xffff;
            let kind_id = (info >> 24) & 0x1f;
            let kind_flag = info >> 31 == 1;
            let kind = match kind_id {
                KIND_INT => {
                    r.u32()?;
                    Kind::Int
                }
                KIND_PTR => Kind::Ptr,
                KIND_ARRAY => {
                    let elem = r.u32()?;
                    r.u32()?; // index type
                    let len = r.u32()?;
                    Kind::Array { elem, len }
                }
                KIND_STRUCT | KIND_UNION => {
                    let mut members = Vec::with_capacity(vlen as usize);
                    for _ in 0..vlen {
                        let m_name = r.u32()?;
                        let type_id = r.u32()?;
                        let offset = r.u32()?;
                        let (bit_offset, bitfield_size) = if kind_flag {
                            (offset & 0xff_ffff, offset >> 24)
                        } else {
                            (offset, 0)
                        };
                        members.push(Member {
                            name: name(m_name),
                            type_id,
                            bit_offset,
                            bitfield_size,
                        });
                    }
                    Kind::Struct { members }
                }
                KIND_ENUM => {
                    let mut values = Vec::with_capacity(vlen as usize);
                    for _ in 0..vlen {
                        let n = r.u32()?;
                        let v = r.u32()?;
                        let v = if kind_flag { v as i32 as i64 } else { v as i64 };
                        values.push((name(n), v));
                    }
                    Kind::Enum { values }
                }
                KIND_ENUM64 => {
                    let mut values = Vec::with_capacity(vlen as usize);
                    for _ in 0..vlen {
                        let n = r.u32()?;
                        let lo = r.u32()? as u64;
                        let hi = r.u32()? as u64;
                        values.push((name(n), ((hi << 32) | lo) as i64));
                    }
                    Kind::Enum { values }
                }
                KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG => {
                    Kind::Alias
                }
                KIND_FWD | KIND_FUNC | KIND_FLOAT => Kind::Other,
                KIND_FUNC_PROTO => {
                    for _ in 0..vlen {
                        r.u32()?;
                        r.u32()?;
                    }
                    Kind::Other
                }
                KIND_VAR | KIND_DECL_TAG => {
                    r.u32()?;
                    Kind::Other
                }
                KIND_DATASEC => {
                    for _ in 0..vlen {
                        r.u32()?;
                        r.u32()?;
                        r.u32()?;
                    }
                    Kind::Other
                }
                _ => return Err(BtfError::Malformed("unknown type kind")),
            };
            types.push(Type {
                name: name(name_off),
                kind,
                size_or_type,
            });
        }

        let mut by_name: HashMap<String, Vec<u32>> = HashMap::new();
        for (id, t) in types.iter().enumerate() {
            if !t.name.is_empty() && matches!(t.kind, Kind::Struct { .. } | Kind::Enum { .. }) {
                by_name
                    .entry(t.name.clone())
                    .or_default()
                    .push(first_id + id as u32);
            }
        }
        Ok(Btf {
            types,
            by_name,
            base,
            first_id,
            strs: if base.is_none() {
                strs.to_vec()
            } else {
                Vec::new()
            },
        })
    }

    /// The name of type `id` (a function's, for the `attach_btf_id` of a
    /// tracing program). None for an anonymous or unknown id.
    pub fn name_of(&self, id: u32) -> Option<&str> {
        self.get(id)
            .map(|t| t.name.as_str())
            .filter(|n| !n.is_empty())
    }

    /// Number of type ids, including the base's.
    fn count(&self) -> u32 {
        self.first_id + self.types.len() as u32
    }

    fn get(&self, id: u32) -> Option<&Type> {
        match self.base {
            Some(b) if id < self.first_id => b.get(id),
            _ => self.types.get(id.checked_sub(self.first_id)? as usize),
        }
    }

    fn ty(&self, id: u32) -> &Type {
        static VOID: Type = Type {
            name: String::new(),
            kind: Kind::Other,
            size_or_type: 0,
        };
        self.get(id).unwrap_or(&VOID)
    }

    /// Strip typedefs and qualifiers.
    fn resolve(&self, mut id: u32) -> u32 {
        for _ in 0..32 {
            match self.get(id) {
                Some(t) if matches!(t.kind, Kind::Alias) => id = t.size_or_type,
                _ => break,
            }
        }
        id
    }

    /// The struct or union named `name`. Several types can share a name (rare);
    /// the one with members wins over an empty forward-ish copy.
    pub fn struct_id(&self, name: &str) -> Result<u32, BtfError> {
        let own = self.by_name.get(name).and_then(|ids| {
            ids.iter()
                .copied()
                .filter(|&id| matches!(self.ty(id).kind, Kind::Struct { .. }))
                .max_by_key(|&id| match &self.ty(id).kind {
                    Kind::Struct { members } => members.len(),
                    _ => 0,
                })
        });
        match (own, self.base) {
            (Some(id), _) => Ok(id),
            (None, Some(b)) => b.struct_id(name),
            (None, None) => Err(BtfError::NoType(format!("struct {name}"))),
        }
    }

    /// Size in bytes of a type (after stripping typedefs).
    pub fn size_of(&self, id: u32) -> u64 {
        let id = self.resolve(id);
        let t = self.ty(id);
        match &t.kind {
            Kind::Ptr => 8,
            Kind::Array { elem, len } => self.size_of(*elem) * *len as u64,
            _ => t.size_or_type as u64,
        }
    }

    /// Find a direct member, looking through anonymous structs and unions.
    /// Returns the member with its offset relative to `struct_id`.
    pub fn member(&self, struct_id: u32, name: &str) -> Option<Member> {
        let Kind::Struct { members } = &self.ty(self.resolve(struct_id)).kind else {
            return None;
        };
        for m in members {
            if m.name == name {
                return Some(m.clone());
            }
            if m.name.is_empty()
                && let Some(mut inner) = self.member(m.type_id, name)
            {
                inner.bit_offset += m.bit_offset;
                return Some(inner);
            }
        }
        None
    }

    /// Byte offset of a dotted member path, e.g. `("module", "core_layout.base")`.
    /// A path step may index an array: `mem[0].base`.
    pub fn offset_of(&self, struct_name: &str, path: &str) -> Result<u64, BtfError> {
        let (off, _) = self.member_path(struct_name, path)?;
        Ok(off)
    }

    /// Byte offset and type id of a dotted member path.
    pub fn member_path(&self, struct_name: &str, path: &str) -> Result<(u64, u32), BtfError> {
        let mut id = self.struct_id(struct_name)?;
        let mut bits: u64 = 0;
        for step in path.split('.') {
            let (field, index) = match step.split_once('[') {
                Some((f, rest)) => (
                    f,
                    rest.trim_end_matches(']')
                        .parse::<u64>()
                        .map_err(|_| BtfError::Malformed("bad index in member path"))?,
                ),
                None => (step, 0),
            };
            let m = self
                .member(id, field)
                .ok_or_else(|| BtfError::NoMember(struct_name.into(), path.into()))?;
            if m.bitfield_size != 0 {
                return Err(BtfError::Malformed("member path ends in a bitfield"));
            }
            bits += m.bit_offset as u64;
            id = self.resolve(m.type_id);
            if let Kind::Array { elem, len } = self.ty(id).kind {
                if index >= len as u64 && len != 0 {
                    return Err(BtfError::Malformed("array index out of range"));
                }
                bits += index * self.size_of(elem) * 8;
                if step.contains('[') {
                    id = self.resolve(elem);
                }
            }
        }
        if bits % 8 != 0 {
            return Err(BtfError::Malformed("member not byte-aligned"));
        }
        Ok((bits / 8, id))
    }

    /// A direct member that may be a bitfield: (byte offset, bit shift, bit width),
    /// for reading a little-endian word at the byte offset.
    pub fn bitfield(&self, struct_name: &str, name: &str) -> Result<(u64, u32, u32), BtfError> {
        let id = self.struct_id(struct_name)?;
        let m = self
            .member(id, name)
            .ok_or_else(|| BtfError::NoMember(struct_name.into(), name.into()))?;
        let bits = match m.bitfield_size {
            0 => (self.size_of(m.type_id) * 8) as u32,
            n => n,
        };
        if bits == 0 || bits > 32 {
            return Err(BtfError::Malformed("bitfield wider than 32 bits"));
        }
        Ok(((m.bit_offset / 8) as u64, m.bit_offset % 8, bits))
    }

    /// Size of the named struct.
    pub fn struct_size(&self, name: &str) -> Result<u64, BtfError> {
        Ok(self.size_of(self.struct_id(name)?))
    }

    /// Length of an array member, e.g. `("net", "nf.hooks_ipv4")`.
    pub fn array_len(&self, struct_name: &str, path: &str) -> Result<u32, BtfError> {
        let (_, id) = self.member_path(struct_name, path)?;
        match self.ty(id).kind {
            Kind::Array { len, .. } => Ok(len),
            _ => Err(BtfError::Malformed("member is not an array")),
        }
    }

    /// Value of an enumerator by name, searching every enum.
    pub fn enum_value(&self, name: &str) -> Option<i64> {
        self.types
            .iter()
            .find_map(|t| match &t.kind {
                Kind::Enum { values } => values.iter().find(|(n, _)| n == name).map(|(_, v)| *v),
                _ => None,
            })
            .or_else(|| self.base.and_then(|b| b.enum_value(name)))
    }

    /// Names and byte offsets of a struct's direct members, in order.
    pub fn members(&self, struct_name: &str) -> Result<Vec<(String, u64)>, BtfError> {
        let id = self.struct_id(struct_name)?;
        let Kind::Struct { members } = &self.ty(self.resolve(id)).kind else {
            return Err(BtfError::NoType(format!("struct {struct_name}")));
        };
        Ok(members
            .iter()
            .map(|m| (m.name.clone(), (m.bit_offset / 8) as u64))
            .collect())
    }

    pub fn has_struct(&self, name: &str) -> bool {
        self.struct_id(name).is_ok()
    }

    pub fn has_member(&self, struct_name: &str, path: &str) -> bool {
        self.member_path(struct_name, path).is_ok()
    }

    #[cfg(test)]
    fn int_type(&self) -> bool {
        self.types.iter().any(|t| matches!(t.kind, Kind::Int))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-built BTF: `struct s { int a; struct { long b; }; char c[4]; }`
    /// plus `enum e { X = 7 }`.
    fn sample() -> Vec<u8> {
        let strs = b"\0int\0long\0char\0s\0a\0b\0c\0e\0X\0";
        let off = |s: &str| {
            let needle = format!("\0{s}\0");
            strs.windows(needle.len())
                .position(|w| w == needle.as_bytes())
                .unwrap() as u32
                + 1
        };
        let info = |kind: u32, vlen: u32| (kind << 24) | vlen;
        let mut t: Vec<u32> = Vec::new();
        // 1: int (4 bytes)
        t.extend([off("int"), info(KIND_INT, 0), 4, 32]);
        // 2: long (8 bytes)
        t.extend([off("long"), info(KIND_INT, 0), 8, 64]);
        // 3: char
        t.extend([off("char"), info(KIND_INT, 0), 1, 8]);
        // 4: anonymous struct { long b; }
        t.extend([0, info(KIND_STRUCT, 1), 8, off("b"), 2, 0]);
        // 5: char[4]
        t.extend([0, info(KIND_ARRAY, 0), 0, 3, 1, 4]);
        // 6: struct s
        t.extend([off("s"), info(KIND_STRUCT, 3), 24]);
        t.extend([off("a"), 1, 0]);
        t.extend([0, 4, 64]);
        t.extend([off("c"), 5, 128]);
        // 7: enum e
        t.extend([off("e"), info(KIND_ENUM, 1), 4, off("X"), 7]);
        let types: Vec<u8> = t.iter().flat_map(|v| v.to_le_bytes()).collect();

        let mut out = Vec::new();
        out.extend(BTF_MAGIC.to_le_bytes());
        out.push(1); // version
        out.push(0); // flags
        out.extend(24u32.to_le_bytes()); // hdr_len
        out.extend(0u32.to_le_bytes()); // type_off
        out.extend((types.len() as u32).to_le_bytes());
        out.extend((types.len() as u32).to_le_bytes()); // str_off
        out.extend((strs.len() as u32).to_le_bytes());
        out.extend(types);
        out.extend(strs);
        out
    }

    #[test]
    fn offsets_through_anonymous_members_and_arrays() {
        let btf = Btf::parse(&sample()).unwrap();
        assert!(btf.int_type());
        assert_eq!(btf.offset_of("s", "a").unwrap(), 0);
        assert_eq!(btf.offset_of("s", "b").unwrap(), 8);
        assert_eq!(btf.offset_of("s", "c").unwrap(), 16);
        assert_eq!(btf.offset_of("s", "c[3]").unwrap(), 19);
        assert_eq!(btf.array_len("s", "c").unwrap(), 4);
        assert_eq!(btf.struct_size("s").unwrap(), 24);
        assert_eq!(btf.enum_value("X"), Some(7));
        assert!(btf.offset_of("s", "nope").is_err());
        assert!(btf.offset_of("t", "a").is_err());
    }

    #[test]
    fn rejects_garbage() {
        assert!(Btf::parse(b"not btf at all").is_err());
        assert!(Btf::parse(&[]).is_err());
    }

    /// The running kernel's BTF is world-readable; check the structs the walkers use.
    #[test]
    fn reads_this_kernels_vmlinux_btf() {
        let Ok(data) = std::fs::read("/sys/kernel/btf/vmlinux") else {
            eprintln!("skipping: no /sys/kernel/btf/vmlinux");
            return;
        };
        let btf = Btf::parse(&data).unwrap();
        assert_eq!(btf.offset_of("list_head", "next").unwrap(), 0);
        assert_eq!(btf.offset_of("list_head", "prev").unwrap(), 8);
        assert!(btf.offset_of("module", "list").is_ok());
        assert!(btf.offset_of("module", "name").is_ok());
        assert!(btf.offset_of("ftrace_ops", "func").is_ok());
        assert!(btf.offset_of("ftrace_ops", "next").is_ok());
        assert!(btf.enum_value("MODULE_STATE_LIVE").is_some());
        // Every path the walkers read.
        for (s, m) in [
            ("module", "state"),
            ("module", "taints"),
            ("mod_tree_root", "root.tree[0]"),
            ("rb_root", "rb_node"),
            ("rb_node", "rb_left"),
            ("rb_node", "rb_right"),
            ("mod_tree_node", "node"),
            ("mod_tree_node", "mod"),
            ("latch_tree_node", "node[0]"),
            ("ftrace_ops", "flags"),
            ("ftrace_ops", "func_hash"),
            ("ftrace_ops_hash", "filter_hash"),
            ("ftrace_hash", "size_bits"),
            ("ftrace_hash", "buckets"),
            ("ftrace_hash", "count"),
            ("ftrace_func_entry", "hlist"),
            ("ftrace_func_entry", "ip"),
        ] {
            assert!(btf.offset_of(s, m).is_ok(), "{s}.{m}");
        }
        assert!(
            btf.offset_of("module", "mem[0].base").is_ok()
                || btf.offset_of("module", "core_layout.base").is_ok()
        );
        assert_eq!(btf.array_len("module", "name").unwrap(), 56);
        assert!(btf.enum_value("FTRACE_OPS_FL_ENABLED").is_some());
        for (s, m) in [
            ("net", "list"),
            ("net", "ns.inum"),
            ("net", "nf.hooks_ipv4"),
            ("nf_hook_entries", "num_hook_entries"),
            ("nf_hook_entries", "hooks"),
            ("nf_hook_entry", "hook"),
            ("nf_hook_entry", "priv"),
            ("nf_hook_ops", "hook"),
            ("nf_hook_ops", "priv"),
            ("nf_hook_ops", "pf"),
            ("nf_hook_ops", "hooknum"),
            ("nf_hook_ops", "priority"),
            ("module", "kallsyms"),
            ("mod_kallsyms", "symtab"),
            ("mod_kallsyms", "num_symtab"),
            ("mod_kallsyms", "strtab"),
        ] {
            assert!(btf.offset_of(s, m).is_ok(), "{s}.{m}");
        }
        assert_eq!(btf.array_len("net", "nf.hooks_ipv4").unwrap(), 5);
        // A bitfield: 8 bits right after the u8 `pf`.
        let (pf, _, _) = btf.bitfield("nf_hook_ops", "pf").unwrap();
        assert_eq!(
            btf.bitfield("nf_hook_ops", "hook_ops_type").unwrap(),
            (pf + 1, 0, 8)
        );
    }

    /// nf_tables' module BTF is split BTF on top of vmlinux.
    #[test]
    fn reads_split_module_btf() {
        let (Ok(base), Ok(module)) = (
            std::fs::read("/sys/kernel/btf/vmlinux"),
            std::fs::read("/sys/kernel/btf/nf_tables"),
        ) else {
            eprintln!("skipping: nf_tables BTF not present");
            return;
        };
        let base: &'static Btf = Box::leak(Box::new(Btf::parse(&base).unwrap()));
        let btf = Btf::parse_split(&module, base).unwrap();
        assert!(btf.offset_of("nft_chain", "name").is_ok());
        assert!(btf.offset_of("nft_chain", "table").is_ok());
        assert!(btf.offset_of("nft_table", "name").is_ok());
        let (_, _, bits) = btf.bitfield("nft_table", "family").unwrap();
        assert_eq!(bits, 6);
        // Base types resolve through the module BTF.
        assert_eq!(btf.offset_of("list_head", "prev").unwrap(), 8);
        assert!(btf.enum_value("NF_HOOK_OP_NF_TABLES").is_some());
        assert!(!base.has_struct("nft_chain") || btf.has_struct("nft_chain"));
    }
}
