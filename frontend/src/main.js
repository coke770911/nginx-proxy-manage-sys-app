import { createApp } from 'vue';
import ElementPlus from 'element-plus';
import zhTw from 'element-plus/es/locale/lang/zh-tw';
import 'element-plus/dist/index.css';
import 'element-plus/theme-chalk/dark/css-vars.css';
import './theme';
import App from './App.vue';

createApp(App).use(ElementPlus, { locale: zhTw }).mount('#app');
