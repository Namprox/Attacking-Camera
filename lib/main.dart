import 'package:flutter/material.dart';
import 'screens/jammer_screen.dart';

void main() => runApp(const CameraJammerApp());

class CameraJammerApp extends StatelessWidget {
  const CameraJammerApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Attacking Camera',
      theme: ThemeData.dark(),
      debugShowCheckedModeBanner: false,
      home: const JammerScreen(),
    );
  }
}