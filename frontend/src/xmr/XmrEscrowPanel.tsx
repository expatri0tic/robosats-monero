import React, { useEffect, useRef, useState } from 'react';
import { Alert, Button, CircularProgress, Paper, Stack, Typography } from '@mui/material';
import { SignerWorker, XmrEscrowClient, type XmrState } from './frostClient';

type Props = {
  orderId: number;
  robotToken: string;
  authToken: string;
  network?: number;
};

/** Monero 2-of-3 escrow panel for an order. Auto-runs pin -> DKG; displays the
 * stagenet deposit address once both traders and the coordinator agree. */
const XmrEscrowPanel = ({ orderId, robotToken, authToken, network = 1 }: Props): React.JSX.Element => {
  const [state, setState] = useState<XmrState | null>(null);
  const [error, setError] = useState<string>('');
  const [busy, setBusy] = useState<boolean>(true);
  const [depositAddress, setDepositAddress] = useState<string>('');
  const workerRef = useRef<SignerWorker | null>(null);

  useEffect(() => {
    let stopped = false;
    const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

    const run = async (): Promise<void> => {
      try {
        const worker = new SignerWorker();
        workerRef.current = worker;
        await worker.start();
        const client = new XmrEscrowClient(orderId, robotToken, authToken, worker);
        let s = await client.getState();
        if (stopped) return;
        setState(s);
        const me = String(s.caller_participant_id);
        const myCoordEdge = `${me}->3`;
        let r2Submitted = false;
        let localDepositAddr = '';
        for (;;) {
          if (stopped) return;
          const hasMyPin = Boolean(s.peer_pins?.[me] && s.peer_secp?.[me]);
          const hasMyR2 = r2Submitted || (s.r2_submitted_edges ?? []).includes(myCoordEdge);
          if (s.phase === 'AWAITING_PINS' && !hasMyPin) {
            s = await client.registerPin(network);
          } else if (s.phase === 'DKG_R1' && !s.r1[me]) {
            s = await client.submitDkgR1(s);
          } else if (s.phase === 'DKG_R2' && !hasMyR2) {
            try {
              s = await client.submitDkgR2(s);
              r2Submitted = true;
            } catch (e) {
              const msg = e instanceof Error ? e.message : String(e);
              if (msg.includes('conflicting R2 blob')) r2Submitted = true;
              if (!msg.includes('conflicting R2 blob')) throw e;
            }
          } else if (
            (s.phase === 'ESCROW_READY' ||
              s.phase === 'CLSAG_SIGNING' ||
              s.phase === 'DISPUTE' ||
              s.phase === 'COMPLETED') &&
            !localDepositAddr
          ) {
            const fin = await client.finalizeDkg(s);
            localDepositAddr = fin.depositAddress;
            if (!stopped) setDepositAddress(localDepositAddr);
          }
          if (!stopped) setState(s);
          if (localDepositAddr && s.phase === 'COMPLETED') break;
          await sleep(localDepositAddr ? 6000 : 4000);
          s = await client.getState();
        }
        if (!stopped) setBusy(false);
      } catch (e) {
        if (!stopped) {
          setError(e instanceof Error ? e.message : String(e));
          setBusy(false);
        }
      }
    };
    void run();
    return () => {
      stopped = true;
      workerRef.current?.stop();
    };
  }, [orderId, robotToken, authToken, network]);

  return (
    <Paper sx={{ p: 2, my: 1 }}>
      <Stack spacing={1}>
        <Typography variant='subtitle1'>Monero 2-of-3 FROST escrow</Typography>
        {error && <Alert severity='error'>{error}</Alert>}
        {busy && !depositAddress && (
          <Stack direction='row' spacing={1} sx={{ alignItems: 'center' }}>
            <CircularProgress size={16} />
            <Typography variant='body2'>{state?.phase ?? 'starting signer...'}</Typography>
          </Stack>
        )}
        {state && (
          <Typography variant='body2'>
            Role: {state.caller_participant_id === 1 ? 'Maker' : 'Taker'} | Phase: {state.phase}
          </Typography>
        )}
        {depositAddress && (
          <>
            <Typography variant='body2'>2-of-3 stagenet deposit address</Typography>
            <Typography variant='body2' sx={{ fontFamily: 'monospace', wordBreak: 'break-all' }}>
              {depositAddress}
            </Typography>
            <Typography variant='caption'>
              Fund this address for escrow and bond. Confirmations are checked independently by both traders.
            </Typography>
            {state?.final_txid_hex && (
              <Typography variant='caption' sx={{ fontFamily: 'monospace', wordBreak: 'break-all' }}>
                Settlement TXID: {state.final_txid_hex}
              </Typography>
            )}
          </>
        )}
        {state?.phase === 'ESCROW_READY' && (
          <Button
            variant='outlined'
            disabled
            title='WASM TX builder inputs wiring is pending; see Phase B notes'
          >
            Release (pending input selection wiring)
          </Button>
        )}
      </Stack>
    </Paper>
  );
};

export default XmrEscrowPanel;
