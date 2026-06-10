enum VendorCategory {
  camera,
  recorder,
  iot,
  router,
  phone,
  computer,
  printer,
  smartTv,
  audio,
  unknown,
}

class VendorClassifier {
  static VendorCategory classify(String vendor) {
    final lower = vendor.toLowerCase();
    // Camera brands
    if (_containsAny(lower, [
      'hikvision',
      'dahua',
      'vivotek',
      'axis',
      'xiongmai',
      'xm',
      'mobotix',
      'bosch security',
      'hanwha',
      'uniview',
      'avigilon',
      'geovision',
      'tiandy',
      'tvt',
      'sricam',
      'foscam',
      'wansview',
      'reolink',
      'ezviz',
      'arlo',
      'wyze',
      'imou',
      'yoosee',
      'ip camera',
      'netcam',
      'camtech',
      'pixord',
      'vstarcam',
      'tenda technology camera',
    ]))
      return VendorCategory.camera;

    if (_containsAny(lower, [
      'nvr',
      'dvr',
      'digital video recorder',
      'network video recorder',
      'surveillance',
      'video recorder',
      'xmeye',
    ]))
      return VendorCategory.recorder;

    if (_containsAny(lower, [
      'tuya',
      'espressif',
      'sonoff',
      'shelly',
      'smart home',
      'iot',
      'esp32',
      'esp8266',
      'broadlink',
      'aqara',
      'yeelight',
    ]))
      return VendorCategory.iot;

    // ... thêm các danh sách khác nếu cần (router, phone, ...)
    return VendorCategory.unknown;
  }

  static bool _containsAny(String input, List<String> keywords) {
    for (final kw in keywords) {
      if (input.contains(kw)) return true;
    }
    return false;
  }
}