/**
 * Nocodeworks Lifefinder View (OpenIddict) provider
 * Public Client + PKCE (no client_secret)
 * baseUrl must be set to the OpenIddict Authority base URL (e.g. https://localhost:4005)
 *
 * scope は lifefinder-view の runtime 用途に揃える
 * (`openid profile email offline_access lifefinder-api`)。
 * member-view (member-api) / tabi-guide (api1) との違いはこの scope のみで、
 * 他の URL は同じ OpenIddict 標準である。
 *
 * ⚠️ preset が必要な理由: module が `providerPresets[provider]` を
 *    **`providers` のキーそのもので**引くため、キーは preset 名でなければならない。
 *    同時にそのキーが callback の path (`/auth/{key}/callback`) にもなる。
 *    汎用 `oidc` preset を使うと path が `/auth/oidc/callback` に固定され、
 *    どのアプリの callback なのかが URL から読めなくなる。
 *
 * 🚨 **DPoP は lifefinder では使わない。**
 *    lifefinder-webapi は素の JwtBearer で検証しており DPoP の middleware を
 *    持たないため、consumer 側が `dpopEnabled: false` を指定する。
 *    preset 自体は DPoP の有無を決めない (member-view / tabi-guide と同じ)。
 */
export declare const lifefinder: Partial<Partial<Omit<import("../server/utils/provider.js.js").OidcProviderConfig, "requiredProperties"> & {
    requiredProperties?: (keyof import("../server/utils/provider.js.js").OidcProviderConfig)[] | undefined;
}> & object & {
    additionalAuthParameters?: object | undefined;
    additionalTokenParameters?: object | undefined;
    additionalLogoutParameters?: object | undefined;
}> & Required<Pick<Partial<Partial<Omit<import("../server/utils/provider.js.js").OidcProviderConfig, "requiredProperties"> & {
    requiredProperties?: (keyof import("../server/utils/provider.js.js").OidcProviderConfig)[] | undefined;
}> & object & {
    additionalAuthParameters?: object | undefined;
    additionalTokenParameters?: object | undefined;
    additionalLogoutParameters?: object | undefined;
}>, "redirectUri">>;
