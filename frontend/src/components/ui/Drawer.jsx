import { Modal } from "./Modal";
import { Sidebar } from "../layout/Sidebar";
export function Drawer({ close }) {
  return (
    <Modal title="Navigation" close={close}>
      <Sidebar close={close} />
    </Modal>
  );
}
