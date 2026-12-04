import { useCallback, useRef, useState } from 'react';

export type DeliverySession = { email: string; current_session_id: string };
export type DeliveryAttempt = { id: number; isCurrent: () => boolean; close: () => void };

export function useReviewedDelivery<T>() {
  const [delivery, setDelivery] = useState<T>();
  const [deliveryBusy, setDeliveryBusy] = useState(false);
  const activeId = useRef<number | undefined>(undefined);
  const nextId = useRef(0);

  const closeDelivery = useCallback(() => {
    activeId.current = undefined;
    setDelivery(undefined);
    setDeliveryBusy(false);
  }, []);

  const beginDelivery = useCallback((): DeliveryAttempt | undefined => {
    if (activeId.current !== undefined) return;
    const id = ++nextId.current;
    activeId.current = id;
    setDeliveryBusy(true);
    const isCurrent = () => activeId.current === id;
    return { id, isCurrent, close: () => { if (isCurrent()) closeDelivery(); } };
  }, [closeDelivery]);

  const isDeliveryBusy = useCallback(() => activeId.current !== undefined, []);
  return { delivery, setDelivery, deliveryBusy, beginDelivery, closeDelivery, isDeliveryBusy };
}
