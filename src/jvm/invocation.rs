//! Local constraints from JVMS 2.9, 4.2.2, 4.3.3, 4.6 and 4.9.1.
//! No class loading or inference about the receiver's initialization state.
use super::{
    JvmError, JvmMemberRef, JvmMethod, JvmName, JvmReferences, JvmSignature, OnceLock, Pool,
    Reader, malformed, modified_utf8_unit,
};

fn ordinary_name(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && !bytes
            .iter()
            .any(|b| matches!(*b, b'.' | b';' | b'[' | b'/' | b'<' | b'>'))
}

impl Pool<'_> {
    fn check_ordinary_name(&self, name: &JvmName) -> Result<(), JvmError> {
        let valid = if !name.truncated {
            // A complete preview already passed the modified UTF-8 reader.
            ordinary_name(name.value.as_bytes())
        } else {
            // An oversized name may be referenced by many call sites. Check
            // its original bytes once per pool entry without expanding it.
            let index = name.constant_pool_index;
            let (origin, raw) = self.utf8(index, name.file_offset)?;
            let cache = self
                .long_method_names
                .get_or_init(|| (0..self.entries.len()).map(|_| OnceLock::new()).collect());
            *cache[usize::from(index)].get_or_init(|| {
                let mut reader = Reader::new(raw, origin);
                while reader.has_data() {
                    if modified_utf8_unit(&mut reader).is_err() {
                        return false;
                    }
                }
                ordinary_name(raw)
            })
        };
        if !valid {
            return Err(malformed(
                name.file_offset,
                "invalid unqualified method name",
            ));
        }
        Ok(())
    }

    pub(super) fn check_definition(
        &self,
        method: &JvmMethod,
        signature: &JvmSignature,
    ) -> Result<(), JvmError> {
        let offset = method.file_offset;
        // static, final, synchronized, bridge, native and abstract.
        const INVALID_CONSTRUCTOR_FLAGS: u16 = 0x0578;
        match method.name.value.as_str() {
            "<init>" => {
                if self.is_interface
                    || signature.result.is_some()
                    || method.access_flags & INVALID_CONSTRUCTOR_FLAGS != 0
                {
                    return Err(malformed(
                        offset,
                        "invalid instance constructor declaration",
                    ));
                }
            }
            "<clinit>" => {
                if signature.result.is_some()
                    || (self.major_version >= 51
                        && (method.access_flags & 8 == 0 || !signature.parameters.is_empty()))
                {
                    return Err(malformed(offset, "invalid class initializer declaration"));
                }
            }
            _ => self.check_ordinary_name(&method.name)?,
        }
        let words: usize = signature.parameters.iter().map(|kind| kind.slots()).sum();
        if method.access_flags & 8 == 0 && words >= 255 && method.name.value != "<clinit>" {
            return Err(malformed(
                offset,
                "argument slots including this exceed 255",
            ));
        }
        Ok(())
    }
}

impl JvmReferences<'_> {
    pub(crate) fn check_call(
        &self,
        opcode: u8,
        offset: usize,
        member: &JvmMemberRef,
        signature: &JvmSignature,
    ) -> Result<(), JvmError> {
        if member.interface && matches!(opcode, 0xb7 | 0xb8) && self.pool.major_version < 52 {
            return Err(malformed(
                offset,
                "interface reference in invokespecial or invokestatic requires class version 52",
            ));
        }
        if member.name.value == "<init>" {
            if opcode != 0xb7
                || member.interface
                || signature.result.is_some()
                || member.owner.value.starts_with('[')
            {
                return Err(malformed(offset, "invalid instance constructor invocation"));
            }
            return Ok(());
        }
        self.pool.check_ordinary_name(&member.name)
    }

    pub(crate) fn check_dynamic_call_name(&self, name: &JvmName) -> Result<(), JvmError> {
        self.pool.check_ordinary_name(name)
    }
}
