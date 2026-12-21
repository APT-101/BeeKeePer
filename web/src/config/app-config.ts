import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  // 产品对外名（用户钦定 NS-5，致敬《机械公敌》机器人型号）。
  name: "NS-5",
  shortName: "NS-5",
  version: packageJson.version,
  copyright: `© ${currentYear}, NS-5.`,
  meta: {
    title: "NS-5 — 自主渗透测试系统",
    description: "LLM 驱动的自主渗透测试系统",
  },
};
