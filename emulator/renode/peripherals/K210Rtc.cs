using Antmicro.Renode.Core;
using Antmicro.Renode.Core.Structure.Registers;
using Antmicro.Renode.Peripherals.Bus;
using Antmicro.Renode.Time;

namespace Antmicro.Renode.Peripherals.Timers
{
    /*
     * Kendryte K210 Real-Time Clock (RTC) model.
     * Source: kendryte-standalone-sdk @ 02576ba67e8797444f3ee3f34c625b5ed048e707
     * (lib/drivers/include/rtc.h, lib/drivers/rtc.c), base 0x50460000, PLIC source 20.
     */
    public class K210Rtc : BasicDoubleWordPeripheral, IKnownSize
    {
        public K210Rtc(IMachine machine) : base(machine)
        {
            IRQ = new GPIO();
            secondTimer = new LimitTimer(machine.ClockSource, 1, this, "rtc_tick", limit: 1,
                direction: Direction.Ascending, enabled: false, workMode: WorkMode.Periodic, eventEnabled: true);
            secondTimer.LimitReached += OnSecondTick;
            DefineRegisters();
            Reset();
        }

        public long Size => 0x100;

        public GPIO IRQ { get; }

        public override void Reset()
        {
            base.Reset();
            secondTimer.Enabled = false;
            dateReg = 0;
            timeReg = 0;
            alarmDateReg = 0;
            alarmTimeReg = 0;
            initialCount = 26000000;
            currentCount = 1;
            interruptCtrl = 0;
            registerCtrl = 0;
            extendedReg = 0;
            IRQ.Unset();
        }

        private void OnSecondTick()
        {
            uint sec = (timeReg >> 10) & 0x3Fu;
            uint min = (timeReg >> 16) & 0x3Fu;
            uint hr = (timeReg >> 24) & 0x1Fu;

            sec++;
            if (sec >= 60)
            {
                sec = 0;
                min++;
                if (min >= 60)
                {
                    min = 0;
                    hr = (hr + 1) % 24;
                }
            }
            timeReg = (timeReg & 0xE0C003FFu) | (sec << 10) | (min << 16) | (hr << 24);
            if ((interruptCtrl & 0x1u) != 0)
            {
                IRQ.Blink();
            }
        }

        private void DefineRegisters()
        {
            Registers.Date.Define(this)
                .WithValueField(0, 32,
                    valueProviderCallback: _ => dateReg,
                    writeCallback: (_, v) => dateReg = (uint)v,
                    name: "date");

            Registers.Time.Define(this)
                .WithValueField(0, 32,
                    valueProviderCallback: _ => timeReg,
                    writeCallback: (_, v) => timeReg = (uint)v,
                    name: "time");

            Registers.AlarmDate.Define(this)
                .WithValueField(0, 32,
                    valueProviderCallback: _ => alarmDateReg,
                    writeCallback: (_, v) => alarmDateReg = (uint)v,
                    name: "alarm_date");

            Registers.AlarmTime.Define(this)
                .WithValueField(0, 32,
                    valueProviderCallback: _ => alarmTimeReg,
                    writeCallback: (_, v) => alarmTimeReg = (uint)v,
                    name: "alarm_time");

            Registers.InitialCount.Define(this, 26000000)
                .WithValueField(0, 32,
                    valueProviderCallback: _ => initialCount,
                    writeCallback: (_, v) => initialCount = (uint)v,
                    name: "initial_count");

            Registers.CurrentCount.Define(this, 1)
                .WithValueField(0, 32,
                    valueProviderCallback: _ => currentCount,
                    writeCallback: (_, v) => currentCount = (uint)v,
                    name: "current_count");

            Registers.InterruptCtrl.Define(this)
                .WithValueField(0, 32,
                    valueProviderCallback: _ => interruptCtrl,
                    writeCallback: (_, v) => interruptCtrl = (uint)v,
                    name: "interrupt_ctrl");

            Registers.RegisterCtrl.Define(this)
                .WithValueField(0, 32,
                    valueProviderCallback: _ => registerCtrl,
                    writeCallback: (_, v) =>
                    {
                        registerCtrl = (uint)v;
                        bool readEn = (registerCtrl & 0x1u) != 0;
                        bool writeEn = (registerCtrl & 0x2u) != 0;
                        secondTimer.Enabled = readEn && !writeEn;
                    },
                    name: "register_ctrl");

            Registers.Extended.Define(this)
                .WithValueField(0, 32,
                    valueProviderCallback: _ => extendedReg,
                    writeCallback: (_, v) => extendedReg = (uint)v,
                    name: "extended");
        }

        private readonly LimitTimer secondTimer;
        private uint dateReg;
        private uint timeReg;
        private uint alarmDateReg;
        private uint alarmTimeReg;
        private uint initialCount;
        private uint currentCount;
        private uint interruptCtrl;
        private uint registerCtrl;
        private uint extendedReg;

        private enum Registers : long
        {
            Date          = 0x00,
            Time          = 0x04,
            AlarmDate     = 0x08,
            AlarmTime     = 0x0C,
            InitialCount  = 0x10,
            CurrentCount  = 0x14,
            InterruptCtrl = 0x18,
            RegisterCtrl  = 0x1C,
            Extended      = 0x28,
        }
    }
}
