/** App version — injected at build time from package.json (vite `define`).
 *  Never hardcode a version label anywhere else; import this instead. */
export const APP_VERSION: string = __APP_VERSION__;
export const APP_VERSION_LABEL = `v${APP_VERSION}`;
