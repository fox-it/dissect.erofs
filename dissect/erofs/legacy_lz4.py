from io import BytesIO


# Copied from https://github.com/srlabs/extractor/blob/main/erofs_tool.py
def legacy_lz4_decompress(buf: bytes) -> bytes:
    """
    https://github.com/lz4/lz4/blob/master/doc/lz4_Block_format.md
    :param buf: Compressed buffer, raw LZ4 without framing or length header
    :param maxlen: Maximum length to extract, will return buffer after extracting that amount of bytes
    :param expected: Optional known decompressed value to debug extraction errors
    :return:
    """
    with BytesIO() as out:
        pos = 0
        while pos < len(buf):
            token_byte = buf[pos]
            pos += 1
            # Get length of literal from input
            literal_length = token_byte >> 4
            if literal_length == 0xF:
                length_byte = buf[pos]
                pos += 1
                literal_length += length_byte
                while length_byte == 0xFF:
                    length_byte = buf[pos]
                    pos += 1
                    literal_length += length_byte
            literal_buf = buf[pos : pos + literal_length]
            pos += literal_length
            out.write(literal_buf)
            if pos == len(buf) or pos == len(buf) - 1:
                break
            offset = buf[pos] + 256 * buf[pos + 1]
            pos += 2
            if offset == 0:
                continue
            matchlength = token_byte & 0x0F
            if matchlength == 0xF:
                length_byte = buf[pos]
                pos += 1
                matchlength += length_byte
                while length_byte == 0xFF:
                    length_byte = buf[pos]
                    pos += 1
                    matchlength += length_byte
            matchlength += 4
            match_pos = out.tell() - offset
            while matchlength > 0:
                copylen = min(matchlength, out.tell() - match_pos)
                copybuf = out.getvalue()[match_pos : match_pos + copylen]
                out.write(copybuf)
                matchlength -= copylen
        return out.getvalue()
