import { DESCRIPTION, NAME } from "@/lib/site";

export default function manifest() {
  return {
    name: NAME,
    short_name: NAME,
    description: DESCRIPTION,
    start_url: "/dashboard",
    display: "standalone",
    background_color: "#0f0f11",
    theme_color: "#0f0f11",
    icons: [
      { src: "/icon-192.png", sizes: "192x192", type: "image/png" },
      { src: "/icon-512.png", sizes: "512x512", type: "image/png" },
    ],
  };
}
