import vue from '@vitejs/plugin-vue'
export default {plugins:[vue()],build:{rollupOptions:{input:'app.ts',output:{entryFileNames:'app.js',assetFileNames:'base.[ext]'}}}}
