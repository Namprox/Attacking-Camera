import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cheat_camera/main.dart';

void main() {
  testWidgets('App starts and displays expected UI elements', (
    WidgetTester tester,
  ) async {
    // Khởi tạo ứng dụng
    await tester.pumpWidget(const CameraJammerApp());

    // Kiểm tra tiêu đề AppBar
    expect(find.text('Attack Camera'), findsOneWidget);

    // Kiểm tra các nút chính
    expect(find.text('QUÉT MẠNG'), findsOneWidget);
    expect(find.text('TẤN CÔNG TẤT CẢ'), findsOneWidget);

    // Kiểm tra các ô nhập liệu
    expect(find.widgetWithText(TextField, 'Thời gian (giây)'), findsOneWidget);
    expect(find.widgetWithText(TextField, 'Số luồng/camera'), findsOneWidget);
  });
}