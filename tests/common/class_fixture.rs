pub(crate) fn class_with_method(descriptor: &[u8], code: &[u8], exception_data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52, 0, 6];
    bytes.extend([1, 0, 1, b'C', 7, 0, 1, 1, 0, 1, b'm', 1]);
    bytes.extend((descriptor.len() as u16).to_be_bytes());
    bytes.extend(descriptor);
    bytes.extend([1, 0, 4, b'C', b'o', b'd', b'e']);
    bytes.extend([0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1]);
    bytes.extend([0, 9, 0, 3, 0, 4, 0, 1, 0, 5]);
    bytes.extend(((8 + code.len() + exception_data.len()) as u32).to_be_bytes());
    bytes.extend([0, 1, 0, 1]);
    bytes.extend((code.len() as u32).to_be_bytes());
    bytes.extend(code);
    bytes.extend(exception_data);
    bytes.extend([0, 0]);
    bytes
}
