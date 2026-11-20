//
// Copyright (c) 2010-2026 Antmicro
//
// This file is licensed under the MIT License.
// Full license text is available in 'licenses/MIT.txt'.
//
using System;
using System.Collections.Generic;

using Antmicro.Migrant;
using Antmicro.Renode.Core;
using Antmicro.Renode.Core.Structure.Registers;
using Antmicro.Renode.Peripherals.Bus;

namespace Antmicro.Renode.Peripherals.UART
{
    [AllowedTranslations(AllowedTranslation.WordToDoubleWord | AllowedTranslation.ByteToDoubleWord)]
    public class RTT : BasicDoubleWordPeripheral, IUART
    {
        public RTT(IMachine machine) : base(machine)
        {
            DefineRegisters();
        }

        public void WriteChar(byte value)
        {
            lock (receiveFifo)
            {
                receiveFifo.Add(value);
            }
        }

        public override void Reset()
        {
            base.Reset();
            lock (receiveFifo)
            {
                receiveFifo.Clear();
            }
        }

        [field: Transient]
        public event Action<byte> CharReceived;

        private void DefineRegisters()
        {
            Register.Transfer.Define(this, 0x0, name: "Transfer")
                .WithValueField(0, 32, valueProviderCallback: _ =>
                {
                    TransferIn();
                    return (uint)dataTransfer;
                }, writeCallback: (_, value) =>
                {
                    dataTransfer = (Transfer)value;
                    TransferOut();
                    TransferIn();
                });
            Register.Size.Define(this, 0x0, name: "Size")
                .WithValueField(0, 32, out dataSize);
            Register.Data.Define(this, 0x0, name: "Data")
                .WithValueField(0, 32, out dataPtr);
        }

        private void TransferOut()
        {
            if (dataTransfer == Transfer.Out)
            {
                foreach (var b in machine.SystemBus.ReadBytes((ulong) dataPtr.Value, (int) dataSize.Value))
                {
                    CharReceived?.Invoke(b);
                }

                dataTransfer = Transfer.Done;
            }
        }

        private void TransferIn()
        {
            if (dataTransfer == Transfer.In)
            {
                lock (receiveFifo)
                {
                    if (receiveFifo.Count < (long) dataSize.Value)
                    {
                        return;
                    }

                    machine.SystemBus.WriteBytes(bytes: receiveFifo.ToArray(), address: (ulong) (dataPtr.Value), startingIndex: 0, count: (long) dataSize.Value);
                    receiveFifo.RemoveRange(0, (int)dataSize.Value);
                    dataTransfer = Transfer.Done;
                }
            }
        }

        private IValueRegisterField dataPtr;
        private Transfer dataTransfer = Transfer.Done;
        private IValueRegisterField dataSize;
        private readonly List<byte> receiveFifo = new List<byte>();

        public uint BaudRate
        {
            get { return 1920; }
        }

        public Bits StopBits {
            get
            {
                return Bits.One;
            }
        }

        public Parity ParityBit
        {
            get {
                return Parity.Even;
            }
        }

        private enum Transfer : uint
        {
            Done = 0,
            Out = 1,
            In = 2
        }

        private enum Register : long
        {
            Transfer = 0x0,
            Size = 0x4,
            Data = 0x8
        }
    }
}