import {
  VaultItemIcon,
  type VaultItemIconSize,
} from "./vault-item-icon";

export function SiteAvatar({
  title,
  url,
  faviconSrc,
  showRichIcons,
  size = "md",
  className,
}: {
  title: string;
  url: string;
  faviconSrc?: string | undefined;
  showRichIcons?: boolean | undefined;
  size?: VaultItemIconSize | undefined;
  className?: string | undefined;
}) {
  return (
    <VaultItemIcon
      type="LOGIN"
      title={title}
      url={url}
      faviconSrc={faviconSrc}
      showRichIcons={showRichIcons}
      size={size}
      className={className}
    />
  );
}
