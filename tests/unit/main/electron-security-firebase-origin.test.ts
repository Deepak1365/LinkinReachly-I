import { describe, expect, it } from 'vitest'
import { isFirebaseAuthOrigin } from '../../../src/main/electron-security'

describe('isFirebaseAuthOrigin', () => {
  it('accepts the exact accounts.google.com origin', () => {
    expect(isFirebaseAuthOrigin('https://accounts.google.com')).toBe(true)
  })

  it('accepts the exact www.googleapis.com origin', () => {
    expect(isFirebaseAuthOrigin('https://www.googleapis.com')).toBe(true)
  })

  it('accepts a real *.firebaseapp.com origin', () => {
    expect(isFirebaseAuthOrigin('https://linkinreachly.firebaseapp.com')).toBe(true)
  })

  it('rejects a lookalike subdomain attack on accounts.google.com', () => {
    // Regression: previously matched because of `origin.startsWith(...)`
    expect(isFirebaseAuthOrigin('https://accounts.google.com.evil.test')).toBe(false)
  })

  it('rejects a lookalike subdomain attack on www.googleapis.com', () => {
    expect(isFirebaseAuthOrigin('https://www.googleapis.com.attacker.example')).toBe(false)
  })

  it('rejects a firebaseapp.com lookalike', () => {
    expect(isFirebaseAuthOrigin('https://evil.firebaseapp.com.attacker.test')).toBe(false)
  })

  it('rejects http (downgrade) for accounts.google.com', () => {
    expect(isFirebaseAuthOrigin('http://accounts.google.com')).toBe(false)
  })

  it('rejects http (downgrade) for firebaseapp.com', () => {
    expect(isFirebaseAuthOrigin('http://linkinreachly.firebaseapp.com')).toBe(false)
  })

  it('rejects an unrelated origin', () => {
    expect(isFirebaseAuthOrigin('https://example.com')).toBe(false)
  })

  it('rejects malformed input', () => {
    expect(isFirebaseAuthOrigin('not-a-url')).toBe(false)
    expect(isFirebaseAuthOrigin('')).toBe(false)
    expect(isFirebaseAuthOrigin(undefined as unknown as string)).toBe(false)
  })

  it('rejects javascript: and data: pseudo-protocols', () => {
    expect(isFirebaseAuthOrigin('javascript:alert(1)')).toBe(false)
    expect(isFirebaseAuthOrigin('data:text/html,hi')).toBe(false)
  })

  it('rejects an origin that just contains the trusted host as a path segment', () => {
    expect(isFirebaseAuthOrigin('https://attacker.test/accounts.google.com')).toBe(false)
  })
})
