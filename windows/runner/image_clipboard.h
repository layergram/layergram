#pragma once

#include <flutter/method_channel.h>
#include <flutter/standard_method_codec.h>
#include <windows.h>
#include <cstring>
#include <vector>

namespace image_clipboard {
using Value = flutter::EncodableValue;
using Bytes = std::vector<uint8_t>;
constexpr SIZE_T kLimit = 16 * 1024 * 1024;

inline bool copy(UINT format, const Bytes& png) {
  if (png.empty() || png.size() > kLimit) return false;
  HGLOBAL memory = GlobalAlloc(GHND, png.size());
  if (!memory) return false;
  auto* data = GlobalLock(memory);
  if (data) {
    std::memcpy(data, png.data(), png.size());
    GlobalUnlock(memory);
    if (EmptyClipboard() && SetClipboardData(format, memory)) return true;
  }
  GlobalFree(memory);
  return false;
}

inline void attach(HWND window, flutter::BinaryMessenger* messenger) {
  flutter::MethodChannel<Value> channel(messenger, "layergram/images",
      &flutter::StandardMethodCodec::GetInstance());
  channel.SetMethodCallHandler([window](const auto& call, auto result) {
    const UINT format = RegisterClipboardFormatW(L"PNG");
    if (!format || !OpenClipboard(window)) {
      result->Error("clipboard", "Clipboard unavailable");
      return;
    }
    struct CloseOnExit {
      ~CloseOnExit() { CloseClipboard(); }
    } guard;
    if (call.method_name() == "copy") {
      const auto* bytes = call.arguments() ? std::get_if<Bytes>(call.arguments()) : nullptr;
      result->Success(Value(bytes && copy(format, *bytes)));
    } else if (call.method_name() == "paste") {
      if (!IsClipboardFormatAvailable(format)) {
        result->Success();
        return;
      }
      HANDLE memory = GetClipboardData(format);
      const SIZE_T size = memory ? GlobalSize(memory) : 0;
      const auto* data = size && size <= kLimit
          ? static_cast<const uint8_t*>(GlobalLock(memory)) : nullptr;
      if (!data) {
        result->Error("image", "Cannot read PNG");
        return;
      }
      Bytes png(data, data + size);
      GlobalUnlock(memory);
      result->Success(Value(std::move(png)));
    } else {
      result->NotImplemented();
    }
  });
}
}  // namespace image_clipboard
