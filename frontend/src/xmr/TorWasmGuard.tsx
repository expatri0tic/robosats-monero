import React from 'react';
import { Alert } from '@mui/material';
import { wasmBlockedMessage, wasmSupported } from './frostClient';

/** Tor Browser (NoScript Safer/Safest) blocks WebAssembly until allowed. */
const TorWasmGuard = (): React.JSX.Element | null => {
  if (wasmSupported()) return null;
  return (
    <Alert severity='warning' variant='filled' sx={{ width: '100%' }}>
      {wasmBlockedMessage()}
    </Alert>
  );
};

export default TorWasmGuard;
