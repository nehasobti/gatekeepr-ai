// https://nuxt.com/docs/api/configuration/nuxt-config
export default defineNuxtConfig({
  compatibilityDate: '2024-11-01',
  devtools: { enabled: false },
  css: ['~/assets/css/main.css'],
  modules: [
    '@nuxtjs/tailwindcss'
  ],
  app: {
    head: {
      title: 'Gatekeeper AI — Quality Gate & Audit Dashboard',
      meta: [
        { charset: 'utf-8' },
        { name: 'viewport', content: 'width=device-width, initial-scale=1' },
        { name: 'description', content: 'Real-time security gates, PR quality audits, and static analysis dashboard.' }
      ],
      link: [
        { rel: 'icon', type: 'image/svg+xml', href: '/favicon.svg' },
        { rel: 'preconnect', href: 'https://fonts.googleapis.com' },
        { rel: 'preconnect', href: 'https://fonts.gstatic.com', crossorigin: '' },
        { rel: 'stylesheet', href: 'https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600&family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap' }
      ]
    }
  },
  runtimeConfig: {
    databaseUrl: process.env.DATABASE_URL || '',
    authSecret: process.env.BETTER_AUTH_SECRET || 'gatekeeper-secret-dev-key-change-in-prod',
    readOnly: process.env.GK_DASHBOARD_READ_ONLY === 'true' || process.env.NUXT_PUBLIC_READ_ONLY === 'true',
    public: {
      appName: 'Gatekeeper AI',
      readOnly: process.env.GK_DASHBOARD_READ_ONLY === 'true' || process.env.NUXT_PUBLIC_READ_ONLY === 'true'
    }
  }
})
