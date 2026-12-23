import { plugin } from "@earendil-works/pi-roam/v1";

export const access = plugin("reta.cloudflare");
export const provider =
	process.env.PI_CF_ACCESS_MODE === "owner" ? "cloudflare-access-owner" : "cloudflare-access";
