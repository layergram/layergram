#pragma once

#include <flutter_linux/flutter_linux.h>
#include <gtk/gtk.h>
#include <cstring>

namespace image_clipboard {
constexpr int kLimit = 16 * 1024 * 1024;

static void provide(GtkClipboard*, GtkSelectionData* data, guint, gpointer user) {
  FlValue* bytes = static_cast<FlValue*>(user);
  gtk_selection_data_set(data, gtk_selection_data_get_target(data), 8,
                         fl_value_get_uint8_list(bytes),
                         static_cast<gint>(fl_value_get_length(bytes)));
}

static void clear(GtkClipboard*, gpointer user) {
  fl_value_unref(static_cast<FlValue*>(user));
}

static void received(GtkClipboard*, GtkSelectionData* data, gpointer user) {
  g_autoptr(FlMethodCall) call = FL_METHOD_CALL(user);
  const int length = gtk_selection_data_get_length(data);
  if (length < 0) {
    fl_method_call_respond_success(call, nullptr, nullptr);
  } else if (length == 0 || length > kLimit) {
    fl_method_call_respond_error(call, "size", nullptr, nullptr, nullptr);
  } else {
    g_autoptr(FlValue) bytes =
        fl_value_new_uint8_list(gtk_selection_data_get_data(data), length);
    fl_method_call_respond_success(call, bytes, nullptr);
  }
}

static void handle(FlMethodChannel*, FlMethodCall* call, gpointer) {
  auto* board = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
  const char* method = fl_method_call_get_name(call);
  if (std::strcmp(method, "paste") == 0) {
    gtk_clipboard_request_contents(board, gdk_atom_intern_static_string("image/png"),
                                   received, g_object_ref(call));
  } else if (std::strcmp(method, "copy") == 0) {
    auto* bytes = fl_method_call_get_args(call);
    if (fl_value_get_type(bytes) != FL_VALUE_TYPE_UINT8_LIST ||
        fl_value_get_length(bytes) > kLimit) {
      fl_method_call_respond_error(call, "image", nullptr, nullptr, nullptr);
      return;
    }
    char mime[] = "image/png";
    GtkTargetEntry target = {mime, 0, 0};
    auto* retained = fl_value_ref(bytes);
    bool ok = gtk_clipboard_set_with_data(board, &target, 1, provide, clear, retained);
    if (!ok) fl_value_unref(retained);
    g_autoptr(FlValue) result = fl_value_new_bool(ok);
    fl_method_call_respond_success(call, result, nullptr);
  } else {
    fl_method_call_respond_not_implemented(call, nullptr);
  }
}

static void attach(FlView* view) {
  g_autoptr(FlStandardMethodCodec) codec = fl_standard_method_codec_new();
  g_autoptr(FlMethodChannel) channel = fl_method_channel_new(
      fl_engine_get_binary_messenger(fl_view_get_engine(view)),
      "layergram/images", FL_METHOD_CODEC(codec));
  fl_method_channel_set_method_call_handler(channel, handle, nullptr, nullptr);
}
}  // namespace image_clipboard
