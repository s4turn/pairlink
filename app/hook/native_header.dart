import 'dart:io';
import 'dart:typed_data';

/// Each staging folder holds a single Rust target. Apple combines the target
/// slices later, when Flutter assembles the application framework.
bool matchesTarget(File file, String platform, String arch) {
  final handle = file.openSync();
  try {
    final prefix = handle.readSync(64);
    if (prefix.length < 64) return false;
    final header = ByteData.sublistView(prefix);
    int u16(int at) => header.getUint16(at, Endian.little);
    int u32(int at) => header.getUint32(at, Endian.little);
    if (platform == 'android' || platform == 'linux') {
      return header.getUint32(0) == 0x7f454c46 &&
          prefix[5] == 1 &&
          prefix[4] == (arch == 'arm' ? 1 : 2) &&
          u16(16) == 3 &&
          u16(18) == {'arm': 40, 'arm64': 183, 'x64': 62}[arch];
    }
    if (platform == 'windows') {
      if (u16(0) != 0x5a4d) return false;
      handle.setPositionSync(u32(60));
      final bytes = handle.readSync(24);
      if (bytes.length != 24) return false;
      final pe = ByteData.sublistView(bytes);
      return pe.getUint32(0) == 0x50450000 &&
          pe.getUint16(4, Endian.little) ==
              {'x64': 0x8664, 'arm64': 0xaa64}[arch] &&
          (pe.getUint16(22, Endian.little) & 0x2000) != 0;
    }
    if (u32(0) != 0xfeedfacf ||
        u32(12) != 6 ||
        u32(4) != {'x64': 0x01000007, 'arm64': 0x0100000c}[arch]) {
      return false;
    }
    handle.setPositionSync(32);
    var remaining = u32(20);
    for (var i = 0; i < u32(16) && remaining >= 8; i++) {
      final bytes = handle.readSync(8);
      if (bytes.length != 8) return false;
      final command = ByteData.sublistView(bytes);
      final kind = command.getUint32(0, Endian.little);
      final size = command.getUint32(4, Endian.little);
      if (size < 8 || size > remaining) return false;
      if (kind == 0x32 && size >= 24) {
        // LC_BUILD_VERSION
        final bytes = handle.readSync(4);
        return bytes.length == 4 &&
            ByteData.sublistView(bytes).getUint32(0, Endian.little) ==
                {'macos': 1, 'ios': 2, 'ios-simulator': 7}[platform];
      }
      // Older deployment targets use LC_VERSION_MIN_*.
      if (kind == 0x24) return platform == 'macos';
      if (kind == 0x25) {
        return platform == (arch == 'x64' ? 'ios-simulator' : 'ios');
      }
      handle.setPositionSync(handle.positionSync() + size - 8);
      remaining -= size;
    }
    return false;
  } finally {
    handle.closeSync();
  }
}
