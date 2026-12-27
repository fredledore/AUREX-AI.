import { Capacitor, registerPlugin } from '@capacitor/core';

const NativeInspector = registerPlugin('AurexAppInspector');

const PERMISSION_LABELS = {
  'android.permission.READ_SMS': 'Чтение SMS',
  'android.permission.RECEIVE_SMS': 'Получение SMS',
  'android.permission.SEND_SMS': 'Отправка SMS',
  'android.permission.READ_CALL_LOG': 'Чтение журнала звонков',
  'android.permission.WRITE_CALL_LOG': 'Изменение журнала звонков',
  'android.permission.READ_CONTACTS': 'Чтение контактов',
  'android.permission.WRITE_CONTACTS': 'Изменение контактов',
  'android.permission.RECORD_AUDIO': 'Микрофон',
  'android.permission.CAMERA': 'Камера',
  'android.permission.ACCESS_FINE_LOCATION': 'Точная геолокация',
  'android.permission.ACCESS_BACKGROUND_LOCATION': 'Геолокация в фоне',
  'android.permission.READ_PHONE_STATE': 'Сведения о телефоне',
  'android.permission.CALL_PHONE': 'Телефонные вызовы',
  'android.permission.REQUEST_INSTALL_PACKAGES': 'Установка APK',
  'android.permission.SYSTEM_ALERT_WINDOW': 'Окна поверх других приложений',
  'android.permission.BIND_ACCESSIBILITY_SERVICE': 'Служба специальных возможностей',
  'android.permission.QUERY_ALL_PACKAGES': 'Просмотр списка приложений',
  'android.permission.RECEIVE_BOOT_COMPLETED': 'Автозапуск после перезагрузки',
  'android.permission.BIND_DEVICE_ADMIN': 'Администрирование устройства',
  'android.permission.READ_EXTERNAL_STORAGE': 'Чтение файлов',
  'android.permission.WRITE_EXTERNAL_STORAGE': 'Изменение файлов',
  'android.permission.MANAGE_EXTERNAL_STORAGE': 'Доступ ко всем файлам'
};

const HIGH_RISK = new Set([
  'android.permission.READ_SMS', 'android.permission.RECEIVE_SMS',
  'android.permission.SEND_SMS', 'android.permission.READ_CALL_LOG',
  'android.permission.WRITE_CALL_LOG', 'android.permission.ACCESS_BACKGROUND_LOCATION',
  'android.permission.MANAGE_EXTERNAL_STORAGE', 'android.permission.BIND_DEVICE_ADMIN'
]);
const MEDIUM_RISK = new Set([
  'android.permission.READ_CONTACTS', 'android.permission.WRITE_CONTACTS',
  'android.permission.RECORD_AUDIO', 'android.permission.CAMERA',
  'android.permission.ACCESS_FINE_LOCATION', 'android.permission.READ_PHONE_STATE',
  'android.permission.CALL_PHONE', 'android.permission.REQUEST_INSTALL_PACKAGES',
  'android.permission.SYSTEM_ALERT_WINDOW', 'android.permission.BIND_ACCESSIBILITY_SERVICE',
  'android.permission.RECEIVE_BOOT_COMPLETED', 'android.permission.READ_EXTERNAL_STORAGE',
  'android.permission.WRITE_EXTERNAL_STORAGE'
]);

export function isAppInspectorAvailable() {
  return Capacitor.isNativePlatform() && Capacitor.getPlatform() === 'android';
}

export async function loadInstalledApps() {
  if (!isAppInspectorAvailable()) throw new Error('Проверка установленных приложений доступна в Android-версии AUREX AI.');
  const result = await NativeInspector.getInstalledApps();
  return Array.isArray(result?.apps) ? result.apps.map(app => {
    const permissions = Array.isArray(app.requestedPermissions) ? app.requestedPermissions : [];
    const high = permissions.filter(permission => HIGH_RISK.has(permission));
    const medium = permissions.filter(permission => MEDIUM_RISK.has(permission));
    return {
      ...app,
      requestedPermissions: permissions,
      highRiskPermissions: high,
      mediumRiskPermissions: medium,
      riskLevel: high.length >= 2 ? 'attention' : high.length || medium.length >= 4 ? 'review' : 'low',
      permissionLabels: permissions.map(permission => PERMISSION_LABELS[permission] || permission.replace(/^android\.permission\./, '').replaceAll('_', ' ').toLowerCase())
    };
  }).sort((a, b) => a.name.localeCompare(b.name, 'ru')) : [];
}
