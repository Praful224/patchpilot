declare module "lucide-react" {
  import type { ForwardRefExoticComponent, RefAttributes, SVGProps } from "react";

  export interface LucideProps extends SVGProps<SVGSVGElement> {
    size?: string | number;
    absoluteStrokeWidth?: boolean;
    strokeWidth?: string | number;
  }

  export type LucideIcon = ForwardRefExoticComponent<
    Omit<LucideProps, "ref"> & RefAttributes<SVGSVGElement>
  >;

  export const Activity: LucideIcon;
  export const AlertOctagon: LucideIcon;
  export const AlertTriangle: LucideIcon;
  export const ArrowDown: LucideIcon;
  export const ArrowRight: LucideIcon;
  export const Check: LucideIcon;
  export const CheckCircle2: LucideIcon;
  export const Clock: LucideIcon;
  export const Copy: LucideIcon;
  export const Cpu: LucideIcon;
  export const Database: LucideIcon;
  export const ExternalLink: LucideIcon;
  export const FileCheck2: LucideIcon;
  export const FileCode2: LucideIcon;
  export const FileJson: LucideIcon;
  export const FileText: LucideIcon;
  export const Filter: LucideIcon;
  export const Fingerprint: LucideIcon;
  export const Flame: LucideIcon;
  export const Globe: LucideIcon;
  export const History: LucideIcon;
  export const KeyRound: LucideIcon;
  export const Lock: LucideIcon;
  export const Menu: LucideIcon;
  export const Network: LucideIcon;
  export const Newspaper: LucideIcon;
  export const Package: LucideIcon;
  export const Play: LucideIcon;
  export const Plus: LucideIcon;
  export const Radio: LucideIcon;
  export const RefreshCw: LucideIcon;
  export const RotateCcw: LucideIcon;
  export const Search: LucideIcon;
  export const Server: LucideIcon;
  export const Shield: LucideIcon;
  export const ShieldAlert: LucideIcon;
  export const ShieldCheck: LucideIcon;
  export const Terminal: LucideIcon;
  export const TerminalSquare: LucideIcon;
  export const X: LucideIcon;
  export const XCircle: LucideIcon;
}
