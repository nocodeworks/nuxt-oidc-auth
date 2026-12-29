import type { RefreshTokenRequest, TokenRequest, UserSession } from '../../types.js';
import type { H3Event } from 'h3';
import type { OidcProviderConfig } from './provider.js';
export declare function useOidcLogger(): import("consola").ConsolaInstance;
export declare const configMerger: import("defu").DefuFn;
/** The token endpoint did not answer (headers and body) within the timeout of a refresh. */
export declare class TokenRequestTimeoutError extends Error {
}
export interface RefreshAccessTokenOptions {
    /**
     * Abort the token request (including reading the response body) after this many milliseconds.
     * The request may still have reached the authorization server and rotated the refresh token.
     */
    timeoutMs?: number;
}
export declare function refreshAccessToken(refreshToken: string, config: OidcProviderConfig, dpopProof?: string, options?: RefreshAccessTokenOptions): Promise<{
    user: Omit<UserSession, "provider">;
    tokens: Record<"refreshToken" | "accessToken" | "idToken", string>;
    expiresIn: string;
    parsedAccessToken: import("./security.js").JwtPayload | Record<string, never>;
}>;
export declare function generateFormDataRequest(requestValues: RefreshTokenRequest | TokenRequest): FormData;
export declare function generateFormUrlEncodedRequest(requestValues: RefreshTokenRequest | TokenRequest): URLSearchParams;
export declare function convertTokenRequestToType(requestValues: RefreshTokenRequest | TokenRequest, requestType?: OidcProviderConfig['tokenRequestType']): FormData | URLSearchParams | RefreshTokenRequest | TokenRequest;
export declare function convertObjectToSnakeCase<T>(object: Record<string, T>): Record<string, T>;
export declare function oidcErrorHandler(event: H3Event, errorText: string, errorCode?: number): Promise<void>;
