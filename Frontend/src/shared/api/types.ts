export type Session = {
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
  user?: CurrentUser;
};

export type CurrentUser = {
  user_id: string;
  email: string;
  roles: string[];
  permissions: string[];
  is_active: boolean;
  email_verified: boolean;
  department_id?: string;
};

export type Asset = {
  id: string;
  external_id?: string;
  serial_number?: string;
  name: string;
  address?: string;
  latitude?: number;
  longitude?: number;
};

export type ProtoTimestamp = { seconds?: number | string; nanos?: number };
