/** Bounded raster header checks for the connection icon browser asset. */
export const CONNECTION_ICON_SOURCE_SCRIPT = String.raw`
  const maxFileBytes = 5 * 1024 * 1024;
  const maxJpegHeaderBytes = 256 * 1024;
  const matches = (bytes, offset, ...signature) => signature.every((byte, i) => bytes[offset + i] === byte);
  const fourCC = (bytes, offset) => String.fromCharCode(...bytes.subarray(offset, offset + 4));
  const fits = (width, height) => width > 0 && height > 0 && width <= 8192 && height <= 8192 && width * height <= 16000000;
  const readHeader = async (file, offset, size) => new Uint8Array(await file.slice(offset, offset + size).arrayBuffer());

  function pngDimensions(bytes) {
    if (bytes.length < 33) return;
    const view = new DataView(bytes.buffer);
    if (view.getUint32(8) !== 13 || fourCC(bytes, 12) !== 'IHDR') return;
    const depths = { 0: [1, 2, 4, 8, 16], 2: [8, 16], 3: [1, 2, 4, 8], 4: [8, 16], 6: [8, 16] };
    if (!depths[bytes[25]]?.includes(bytes[24]) || bytes[26] !== 0 || bytes[27] !== 0 || bytes[28] > 1) return;
    let crc = 0xffffffff;
    for (const byte of bytes.subarray(12, 29)) {
      crc ^= byte;
      for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
    if ((~crc >>> 0) === view.getUint32(29)) return [view.getUint32(16), view.getUint32(20)];
  }

  function jpegDimensions(bytes, fileSize) {
    const view = new DataView(bytes.buffer);
    let offset = 2;
    let dimensions;
    let components;
    for (let segments = 0; segments < 256 && offset < bytes.length; segments++) {
      if (bytes[offset++] !== 0xff) return;
      while (bytes[offset] === 0xff) offset++;
      if (offset + 3 > bytes.length) return;
      const marker = bytes[offset++];
      const length = view.getUint16(offset);
      const end = offset + length;
      if (length < 2 || end > bytes.length) return;
      if (marker === 0xc0 || marker === 0xc1 || marker === 0xc2) {
        if (dimensions || length < 8 || bytes[offset + 2] !== 8) return;
        components = bytes[offset + 7];
        if (![1, 3, 4].includes(components) || length !== 8 + 3 * components) return;
        dimensions = [view.getUint16(offset + 5), view.getUint16(offset + 3)];
        if (!fits(...dimensions)) return;
      } else if (marker === 0xda) {
        const scanComponents = bytes[offset + 2];
        if (dimensions && scanComponents > 0 && scanComponents <= components && length === 6 + 2 * scanComponents && end < fileSize) {
          return dimensions;
        }
        return;
      } else if (!(marker >= 0xe0 && marker <= 0xef) && ![0xc4, 0xdb, 0xdd, 0xfe].includes(marker)) return;
      offset = end;
    }
  }

  function webpFrame(kind, bytes, length) {
    const view = new DataView(bytes.buffer);
    if (kind === 'VP8 ') {
      if (length < 10 || bytes.length < 18 || (bytes[8] & 1) || !matches(bytes, 11, 0x9d, 0x01, 0x2a)) return;
      const width = view.getUint16(14, true);
      const height = view.getUint16(16, true);
      if (width < 16384 && height < 16384) return [width, height];
    } else if (length >= 5 && bytes.length >= 13 && bytes[8] === 0x2f) {
      const bits = view.getUint32(9, true);
      if (bits >>> 29 === 0) return [(bits & 0x3fff) + 1, ((bits >>> 14) & 0x3fff) + 1];
    }
  }

  async function webpDimensions(file, header) {
    const view = new DataView(header.buffer);
    if (view.getUint32(4, true) + 8 !== file.size || file.size % 2) return;
    let offset = 12;
    let dimensions;
    let canvasSize;
    const seen = new Set();
    // Read only chunk headers and image dimensions, including after large metadata blocks.
    for (let chunks = 0; chunks < 64 && offset < file.size; chunks++) {
      const bytes = await readHeader(file, offset, 18);
      if (bytes.length < 8) return;
      const kind = fourCC(bytes, 0);
      const length = new DataView(bytes.buffer).getUint32(4, true);
      const next = offset + 8 + length + (length % 2);
      if (next > file.size || seen.has(kind)) return;
      seen.add(kind);
      if (kind === 'VP8X' && offset === 12) {
        // Accept static WebP. Animation needs separate bounds for every frame.
        if (length !== 10 || bytes.length < 18 || (bytes[8] & ~0x3c) || !matches(bytes, 9, 0, 0, 0)) return;
        const u24 = start => 1 + bytes[start] + (bytes[start + 1] << 8) + (bytes[start + 2] << 16);
        canvasSize = [u24(12), u24(15)];
        if (!fits(...canvasSize)) return;
      } else if (kind === 'VP8 ' || kind === 'VP8L') {
        if (dimensions) return;
        dimensions = webpFrame(kind, bytes, length);
        if (!dimensions || !fits(...dimensions)) return;
        if (canvasSize && (dimensions[0] !== canvasSize[0] || dimensions[1] !== canvasSize[1])) return;
      } else if (!canvasSize || !['ICCP', 'ALPH', 'EXIF', 'XMP '].includes(kind)) return;
      offset = next;
    }
    if (offset === file.size) return dimensions;
  }

  async function sourceType(file) {
    if (file.size > maxFileBytes) return;
    const header = await readHeader(file, 0, 33);
    if (matches(header, 0, 137, 80, 78, 71, 13, 10, 26, 10)) {
      const dimensions = pngDimensions(header);
      if (file.size > 33 && dimensions && fits(...dimensions)) return 'image/png';
    } else if (matches(header, 0, 0xff, 0xd8, 0xff)) {
      if (jpegDimensions(await readHeader(file, 0, maxJpegHeaderBytes), file.size)) return 'image/jpeg';
    } else if (fourCC(header, 0) === 'RIFF' && fourCC(header, 8) === 'WEBP') {
      if (await webpDimensions(file, header)) return 'image/webp';
    }
  }
`;
