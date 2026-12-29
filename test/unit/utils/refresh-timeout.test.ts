/**
 * Refresh request timeout
 *
 * Runs `refreshAccessToken` with the real ofetch against a local server that stalls, to show the
 * timeout ends the request both before the headers and while the body is being read (ofetch's own
 * `timeout` option stops its timer once the headers arrive).
 */

import type { AddressInfo } from 'node:net'
import { createServer } from 'node:http'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'

vi.mock('#imports', () => ({ useRuntimeConfig: () => ({}) }))
vi.mock('nitropack/runtime', () => ({ useStorage: () => ({}) }))

const { TokenRequestTimeoutError, refreshAccessToken } =
  await import('../../../src/runtime/server/utils/oidc')

const server = createServer((req, res) => {
  if (req.url === '/stall-body') {
    // Headers and the start of the body, then nothing.
    res.writeHead(200, { 'content-type': 'application/json' })
    res.write('{"access_token":')
    return
  }
  if (req.url === '/ok') {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ access_token: 'access', refresh_token: 'rotated', expires_in: '60' }))
    return
  }
  // '/stall-headers': never answer
})

let base = ''
beforeAll(async () => {
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
afterAll(async () => {
  server.closeAllConnections()
  await new Promise((resolve) => server.close(resolve))
})

const config = (path: string) =>
  ({
    clientId: 'client',
    tokenUrl: `${base}${path}`,
    tokenRequestType: 'form-urlencoded',
    authenticationScheme: 'none',
    skipAccessTokenParsing: true,
  }) as any

describe('refresh request timeout', () => {
  it.each(['/stall-headers', '/stall-body'])('gives up after the timeout (%s)', async (path) => {
    const started = Date.now()

    await expect(
      refreshAccessToken('refresh', config(path), undefined, { timeoutMs: 200 }),
    ).rejects.toBeInstanceOf(TokenRequestTimeoutError)

    const elapsed = Date.now() - started
    expect(elapsed).toBeGreaterThanOrEqual(150)
    expect(elapsed).toBeLessThan(2000)
  })

  it('returns the tokens when the server answers in time', async () => {
    const { tokens } = await refreshAccessToken('refresh', config('/ok'), undefined, {
      timeoutMs: 2000,
    })

    expect(tokens.refreshToken).toBe('rotated')
  })
})
