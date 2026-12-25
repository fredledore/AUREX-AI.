import { createClient } from '@supabase/supabase-js';
import { Capacitor } from '@capacitor/core';
import { App } from '@capacitor/app';
import { Browser } from '@capacitor/browser';

export const SUPABASE_URL = 'https://fslmcxlsfmqbdpprryob.supabase.co';
export const SUPABASE_PUBLISHABLE_KEY = 'sb_publishable_GZfkLy4MKqhQdDbjN520iQ_z_Ykbaw4';
export const AUTH_REDIRECT = 'com.aurexai.app://auth/callback';

export const supabase = createClient(SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY, {
  auth: {
    autoRefreshToken: true,
    persistSession: true,
    detectSessionInUrl: true,
    flowType: 'implicit'
  }
});

export async function signInWithGoogle() {
  const native = Capacitor.isNativePlatform();
  const { data, error } = await supabase.auth.signInWithOAuth({
    provider: 'google',
    options: {
      redirectTo: native ? AUTH_REDIRECT : window.location.origin + '/auth/callback',
      skipBrowserRedirect: native
    }
  });
  if (error) throw error;
  if (native) {
    if (!data?.url) throw new Error('Supabase не вернул адрес авторизации Google');
    await Browser.open({ url: data.url, presentationStyle: 'popover' });
  } else if (data?.url) {
    window.location.assign(data.url);
  }
}

export async function registerAuthDeepLinks(onError = () => {}) {
  if (!Capacitor.isNativePlatform()) return;
  const consumeUrl = async url => {
    if (!url) return;
    try {
      const parsed = new URL(url);
      const params = new URLSearchParams(parsed.hash.replace(/^#/, '') || parsed.search.replace(/^\?/, ''));
      const accessToken = params.get('access_token');
      const refreshToken = params.get('refresh_token');
      const code = params.get('code');
      if (accessToken && refreshToken) {
        const { error } = await supabase.auth.setSession({ access_token: accessToken, refresh_token: refreshToken });
        if (error) throw error;
      } else if (code) {
        const { error } = await supabase.auth.exchangeCodeForSession(code);
        if (error) throw error;
      } else if (params.get('error_description')) {
        throw new Error(params.get('error_description'));
      }
      await Browser.close().catch(() => {});
    } catch (error) {
      onError(error instanceof Error ? error.message : 'Не удалось завершить вход');
    }
  };
  await App.addListener('appUrlOpen', ({ url }) => consumeUrl(url));
  const launch = await App.getLaunchUrl();
  if (launch?.url) await consumeUrl(launch.url);
}
