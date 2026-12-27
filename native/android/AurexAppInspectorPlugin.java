package com.aurexai.app;

import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.os.Build;

import com.getcapacitor.JSArray;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

@CapacitorPlugin(name = "AurexAppInspector")
public class AurexAppInspectorPlugin extends Plugin {
    @PluginMethod
    public void getInstalledApps(PluginCall call) {
        try {
            PackageManager pm = getContext().getPackageManager();
            Intent launcherIntent = new Intent(Intent.ACTION_MAIN);
            launcherIntent.addCategory(Intent.CATEGORY_LAUNCHER);
            List<ResolveInfo> launchables = pm.queryIntentActivities(launcherIntent, 0);
            JSArray apps = new JSArray();
            Set<String> seen = new HashSet<>();

            for (ResolveInfo resolved : launchables) {
                if (resolved.activityInfo == null || resolved.activityInfo.applicationInfo == null) continue;
                ApplicationInfo info = resolved.activityInfo.applicationInfo;
                String packageName = info.packageName;
                if (packageName == null || packageName.equals(getContext().getPackageName()) || !seen.add(packageName)) continue;

                PackageInfo packageInfo;
                try {
                    packageInfo = pm.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS);
                } catch (PackageManager.NameNotFoundException ignored) {
                    continue;
                }

                JSObject app = new JSObject();
                CharSequence label = resolved.loadLabel(pm);
                app.put("name", label == null ? packageName : label.toString());
                app.put("packageName", packageName);
                app.put("versionName", packageInfo.versionName == null ? "" : packageInfo.versionName);
                app.put("versionCode", Build.VERSION.SDK_INT >= 28 ? packageInfo.getLongVersionCode() : packageInfo.versionCode);
                app.put("systemApp", (info.flags & ApplicationInfo.FLAG_SYSTEM) != 0);
                app.put("updatedSystemApp", (info.flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0);
                app.put("firstInstallTime", packageInfo.firstInstallTime);
                app.put("lastUpdateTime", packageInfo.lastUpdateTime);

                JSArray permissions = new JSArray();
                if (packageInfo.requestedPermissions != null) {
                    for (String permission : packageInfo.requestedPermissions) {
                        if (permission != null) permissions.put(permission);
                    }
                }
                app.put("requestedPermissions", permissions);

                try {
                    if (Build.VERSION.SDK_INT >= 30) {
                        app.put("installer", pm.getInstallSourceInfo(packageName).getInstallingPackageName());
                    } else {
                        app.put("installer", pm.getInstallerPackageName(packageName));
                    }
                } catch (Exception ignored) {
                    app.put("installer", "");
                }
                apps.put(app);
            }

            call.resolve(new JSObject().put("apps", apps).put("count", apps.length()));
        } catch (Exception error) {
            call.reject("Не удалось получить список приложений: " + error.getMessage(), error);
        }
    }
}
