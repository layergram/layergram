abstract final class ImageFormatV1 {
  static const prefix = 'LG-photo-1:';
  static const maxBytes = 5400;
  static const capacity = 96 * 207 - 38;
  static bool matches(String text) => text.startsWith(prefix);
}
