// E2E harness entry: imports the REAL Forge frontend unchanged.
// esbuild aliases @forge/react and @forge/bridge to e2e/mocks/*
// (semantic DOM + real-core invoke). See docs/TESTING.md.
import '../src/frontend/index.jsx';
