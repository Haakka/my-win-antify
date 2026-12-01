<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { Folder } from "lucide-vue-next";
import { getCachedAppIcon, requestAppIcon } from "@/composables/useAppIcons";

const props = withDefaults(
  defineProps<{
    target?: string | null;
    name: string;
    kind?: "executablePath" | "processName" | "directory";
    size?: "sm" | "md" | "lg";
  }>(),
  {
    target: null,
    kind: "executablePath",
    size: "md",
  },
);

const imgError = ref(false);

watch(
  () => props.target,
  (nextTarget) => {
    imgError.value = false;
    if (nextTarget) {
      requestAppIcon(nextTarget);
    }
  },
  { immediate: true },
);

const iconSrc = computed(() => {
  if (imgError.value || !props.target) return null;
  return getCachedAppIcon(props.target) ?? null;
});

const sizeClasses = computed(() => {
  switch (props.size) {
    case "sm":
      return "h-5 w-5 rounded text-[10px]";
    case "lg":
      return "h-8 w-8 rounded-lg text-[13px]";
    default:
      return "h-7 w-7 rounded-lg text-[12px]";
  }
});

const folderIconSize = computed(() => {
  switch (props.size) {
    case "sm":
      return "h-3 w-3";
    case "lg":
      return "h-4.5 w-4.5";
    default:
      return "h-4 w-4";
  }
});

const fallbackInitial = computed(() => {
  const trimmed = props.name.trim();
  return (trimmed.slice(0, 1) || "?").toUpperCase();
});
</script>

<template>
  <div
    v-if="iconSrc"
    class="flex shrink-0 items-center justify-center overflow-hidden"
    :class="sizeClasses"
  >
    <img
      :src="iconSrc"
      :alt="name"
      draggable="false"
      class="h-full w-full object-contain"
      @error="imgError = true"
    />
  </div>
  <div
    v-else-if="kind === 'directory'"
    class="flex shrink-0 items-center justify-center bg-amber-50 text-amber-600 dark:bg-amber-500/15 dark:text-amber-300"
    :class="sizeClasses"
  >
    <Folder :class="folderIconSize" />
  </div>
  <div
    v-else
    class="flex shrink-0 items-center justify-center bg-slate-900 font-bold text-white"
    :class="sizeClasses"
  >
    {{ fallbackInitial }}
  </div>
</template>
