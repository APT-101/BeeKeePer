import { redirect } from "next/navigation";

// 资产同步并入资产收集中心（通道③ 外部平台导入）——旧路由重定向。
export default function AssetSyncRedirect() {
  redirect("/function/assets/collect");
}
