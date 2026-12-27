import { Capacitor, registerPlugin } from '@capacitor/core';
import { analyzeAppPermissions } from './app-permissions.js';

const NativeInspector = registerPlugin('AurexAppInspector');


export function isAppInspectorAvailable() {
  return Capacitor.isNativePlatform() && Capacitor.getPlatform() === 'android';
}

export async function loadInstalledApps() {
  if (!isAppInspectorAvailable()) throw new Error('Проверка установленных приложений доступна в Android-версии AUREX AI.');
  const result = await NativeInspector.getInstalledApps();
  return Array.isArray(result?.apps) ? result.apps.map(app => {
    return { ...app, ...analyzeAppPermissions(app.requestedPermissions) };
  }).sort((a, b) => a.name.localeCompare(b.name, 'ru')) : [];
}
