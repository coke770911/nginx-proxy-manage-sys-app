// @ts-check
import { ref, watch } from 'vue';

/** @typedef {'light' | 'dark'} ThemeMode */

const THEME_KEY = 'theme';

/** @returns {ThemeMode} 已儲存的選擇；沒有則跟隨作業系統設定 */
function initialTheme() {
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === 'light' || saved === 'dark') return saved;
  } catch { /* 無痕或封鎖儲存時忽略 */ }
  return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

/** 目前主題（淺色 / 深色），切換後記在 localStorage */
export const theme = ref(/** @type {ThemeMode} */ (initialTheme()));

/** @param {ThemeMode} mode */
function apply(mode) {
  const root = document.documentElement;
  root.classList.toggle('dark', mode === 'dark'); // Element Plus 深色變數掛在 html.dark
  root.style.colorScheme = mode;
}

apply(theme.value);
watch(theme, (/** @type {ThemeMode} */ mode) => {
  apply(mode);
  try { localStorage.setItem(THEME_KEY, mode); } catch { /* ignore */ }
});

/** @returns {void} 淺色 ⇄ 深色 */
export function toggleTheme() {
  theme.value = theme.value === 'dark' ? 'light' : 'dark';
}
