export type Backend = "pcsc" | "at" | "qmi" | "mbim" | "sim" | "omapi" | "usb";

export interface DeviceSpec {
  backend: Backend;
  reader: string | null;
  device: string | null;
  slot: number;
  baud: number;
}

export interface Options {
  extra_ca_pem: string | null;
  insecure_tls: boolean;
  chunk: number | null;
}

export interface Profile {
  iccid: string;
  isdp_aid: string | null;
  state: "enabled" | "disabled" | null;
  nickname: string | null;
  service_provider_name: string | null;
  profile_name: string | null;
  profile_class: "test" | "provisioning" | "operational" | null;
}

export interface EuiccInfo2 {
  profile_version: string | null;
  svn: string | null;
  firmware_version: string | null;
  installed_applications: number | null;
  free_nonvolatile_memory: number | null;
  free_volatile_memory: number | null;
  pp_version: string | null;
  sas_accreditation_number: string | null;
  ci_pkid_verification: string[];
  ci_pkid_signing: string[];
}

export interface ChipInfo {
  eid: string;
  default_dp_address: string | null;
  root_ds_address: string | null;
  euicc_info2: EuiccInfo2 | null;
}

export interface Notification {
  seq_number: number;
  operation: string;
  address: string;
  iccid: string | null;
}

export interface NotificationResult {
  seq_number: number;
  operation: string;
  sent: boolean;
  removed: boolean;
  error: string | null;
}

export interface OperationResult {
  notifications: NotificationResult[];
  notification_error?: string;
}

export interface DownloadResult {
  iccid: string | null;
  profile: Profile | null;
  notification_seq: number | null;
  notification_sent: boolean;
}

export interface DiscoveredEvent {
  event_id: string;
  rsp_server_address: string;
  activation_code: string;
}

export type RlpaEvent =
  | { type: "step"; message: string }
  | { type: "metadata"; profile: Profile };

export type Request =
  | { cmd: "chip.info" }
  | { cmd: "chip.set_default_dp"; address: string }
  | { cmd: "profile.list" }
  | { cmd: "profile.enable"; iccid: string }
  | { cmd: "profile.disable"; iccid: string }
  | { cmd: "profile.delete"; iccid: string; confirm: true }
  | { cmd: "profile.nickname"; iccid: string; nickname: string }
  | {
      cmd: "profile.download";
      activation_code?: string;
      smdp?: string;
      matching_id?: string;
      confirmation_code?: string;
      tac?: string;
    }
  | { cmd: "profile.discovery"; smds?: string }
  | { cmd: "notification.list" }
  | { cmd: "notification.process"; seq: number[] }
  | { cmd: "notification.remove"; seq: number[]; confirm: true };
