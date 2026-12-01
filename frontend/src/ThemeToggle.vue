<script setup>
// @ts-check
import { computed } from 'vue';
import { Moon, Sunny } from '@element-plus/icons-vue';
import { theme, toggleTheme } from './theme';

/** @type {import('vue').ComputedRef<string>} */
const label = computed(() => (theme.value === 'dark' ? '切換為淺色主題' : '切換為深色主題'));
</script>

<template>
  <el-button native-type="button" :icon="theme === 'dark' ? Sunny : Moon" circle :title="label" :aria-label="label" @click="toggleTheme" />
</template>
