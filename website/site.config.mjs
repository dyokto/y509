// Project-specific settings for the docs site. The rest of website/ is the shared
// template from dyokto/.github docs-site/; see site.config.example.mjs there.
export default {
  owner: 'dyokto',
  name: 'y509',
  // /y509/ is the hand-made landing page in docs/index.html; the docs live
  // under it. .github/workflows/pages.yml puts both in one Pages artifact.
  base: '/y509/docs',
  license: 'Apache-2.0',
  // The landing page's fonts and Catppuccin colours.
  css: './src/custom/y509.css',
  description:
    'A TUI and CLI for X.509 certificate chains: checks whether a chain verifies, and whether it was served correctly.',
  tagline: ['Find out who', 'signed it.'],
  pitch: 'Break a chain and fix it offline, then look up any flag, exit code or JSON field.',
  // /y509/ already introduces the tool, so the docs home is the list of pages.
  homeQuickstart: false,
  says: 'Says who?',
  primaryDoc: { slug: 'validate', label: 'Validating from a script' },
  verify:
    'Each release has a cosign-signed checksums.txt, an SPDX SBOM per archive and SLSA build provenance.',
  pages: [
    { src: 'docs/quickstart.md', slug: 'quickstart' },
    { src: 'README.md', slug: 'overview', title: 'Overview', description: 'What y509 checks, and what it leaves to other tools.' },
    { src: 'docs/guide/install.md', slug: 'install', description: 'Homebrew, winget, Scoop, the AUR, Nix, FreeBSD, Go and plain binaries.', group: 'Guides' },
    { src: 'docs/guide/errors.md', slug: 'errors', title: 'TLS certificate errors: curl, OpenSSL, Python, Node.js, Go and Java', description: 'What "unable to get local issuer certificate", "signed by unknown authority" and "PKIX path building failed" mean, and what to fix on the server.', group: 'Guides' },
    { src: 'docs/guide/usage.md', slug: 'usage', description: 'Open a file, a live server, a mail server or a pipe.', group: 'Guides' },
    { src: 'docs/guide/validate.md', slug: 'validate', description: 'Exit codes, revocation, FIPS policy and how the chain was served.', group: 'Guides' },
    { src: 'docs/guide/paths.md', slug: 'paths', description: 'Would curl, Debian, Java or an old Chrome accept this chain?', group: 'Guides' },
    { src: 'docs/guide/json.md', slug: 'json', description: 'Every field, and the jq checks worth gating on.', group: 'Guides' },
    { src: 'docs/guide/github-action.md', slug: 'github-action', description: 'Fail a workflow on the findings you name.', group: 'Guides' },
    { src: 'docs/guide/tui.md', slug: 'tui', description: 'Keys, colors and the config file.', group: 'Guides' },
    { src: 'docs/guide/verify-releases.md', slug: 'verify-releases', description: 'Check the signature and provenance before you run a binary.', group: 'Guides' },
    { src: 'ROADMAP.md', slug: 'roadmap', title: 'Roadmap', description: 'What may come next.', group: 'Project' },
    { src: 'SECURITY.md', slug: 'security', title: 'Security policy', description: 'How to report a vulnerability.', group: 'Project' },
    { src: 'CONTRIBUTING.md', slug: 'contributing', title: 'Contributing', description: 'How to build, test and send a change.', group: 'Project' },
    { src: 'RELEASING.md', slug: 'releasing', title: 'Releasing', description: 'How a release is cut.', group: 'Project' },
    { src: 'CODE_OF_CONDUCT.md', slug: 'code-of-conduct', title: 'Code of conduct', description: 'How we treat each other.', group: 'Project' },
  ],
  collapsed: ['Project'],
  quickstart: {
    files: ['docs/quickstart.md', 'docs/guide/errors.md'],
    setup: 'CGO_ENABLED=0 go build -o bin/ ./cmd/y509 && go run scripts/gen_quickstart_certs.go',
    path: ['bin'],
    // A release prints 1.18.0, a source build v1.18.0 or a pseudo-version;
    // the commit and build time differ per build.
    replace: [
      [/^Build: .*$/gm, 'Build: BUILD'],
      [/\bv?\d+\.\d+\.\d+\S*|\bdev\b/g, 'VERSION'],
    ],
  },
};
