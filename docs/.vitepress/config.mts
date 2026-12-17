import { defineConfig } from 'vitepress'
import { withMermaid } from 'vitepress-plugin-mermaid'
import milkybarGrammar from './milkybar-grammar'

export default withMermaid(
  defineConfig({
    title: 'Milkybar',
    srcExclude: ['README.md', 'DEPLOY.md'],
    description: 'Write a cryptographic protocol down. Milkybar runs it, then attacks it.',
    lang: 'en-GB',
    head: [
      ['link', { rel: 'icon', href: '/favicon.svg', type: 'image/svg+xml' }],
      ['meta', { name: 'theme-color', content: '#fffdf8' }],
    ],
    themeConfig: {
      logo: '/logo.svg',
      nav: [
        { text: 'Introduction', link: '/' },
        { text: 'How it works', link: '/how-it-works' },
        { text: 'Language', link: '/language' },
        { text: 'Examples', link: '/examples/' },
        { text: 'Building blocks', link: '/functions' },
        { text: 'Results', link: '/results' },
        { text: 'Project', link: '/project' },
      ],
      sidebar: [
        {
          text: 'Start here',
          items: [
            { text: 'Introduction', link: '/' },
            { text: 'How the language works', link: '/how-it-works' },
          ],
        },
        {
          text: 'Reference',
          items: [
            { text: 'Language reference', link: '/language' },
            { text: 'Reusable building blocks', link: '/functions' },
            { text: 'Understanding results', link: '/results' },
          ],
        },
        {
          text: 'Examples',
          items: [
            { text: 'Overview', link: '/examples/' },
            { text: 'Schnorr proofs', link: '/examples/schnorr' },
            { text: 'Commit-reveal', link: '/examples/commit-reveal' },
            { text: 'Diffie-Hellman', link: '/examples/diffie-hellman' },
            { text: 'Nonce reuse and masks', link: '/examples/nonce-reuse' },
            { text: 'Weak Fiat-Shamir and soundness', link: '/examples/fiat-shamir-limits' },
            { text: 'ElGamal, Pedersen, DLEQ', link: '/examples/elgamal-pedersen-dleq' },
            { text: 'Reading an ATTACK transcript', link: '/examples/attack-transcript' },
          ],
        },
        {
          text: 'Project',
          items: [
            { text: 'Architecture and contributing', link: '/project' },
          ],
        },
      ],
      search: { provider: 'local' },
      socialLinks: [
        { icon: 'github', link: 'https://github.com/KodeyThomas/milkybar' },
      ],
      editLink: {
        pattern: 'https://github.com/KodeyThomas/milkybar/edit/main/docs/:path',
        text: 'Edit this page on GitHub',
      },
      footer: {
        message: 'MIT licensed. HOLDS is not a proof — read the printed bounds.',
        copyright: 'Milkybar',
      },
      outline: { level: [2, 3], label: 'On this page' },
    },
    markdown: {
      languages: [milkybarGrammar],
      theme: { light: 'github-light', dark: 'github-dark' },
    },
    mermaid: {
      theme: 'default',
      securityLevel: 'loose',
      flowchart: { curve: 'basis' },
    },
    mermaidPlugin: { class: 'mermaid mb-mermaid' },
  })
)
