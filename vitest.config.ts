import { defineConfig } from 'vitest/config';

const nodeFlags = process.allowedNodeEnvironmentFlags;
const execArgv = nodeFlags?.has('--no-experimental-webstorage')
  ? ['--no-experimental-webstorage']
  : [];

export default defineConfig({
  test: {
    environment: 'jsdom',
    globals: true,
    execArgv,
  },
});
