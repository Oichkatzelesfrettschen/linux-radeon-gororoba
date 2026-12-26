// SPDX-License-Identifier: MIT
/*
 * Runs radeon_fence_check_lockup on the host with refused hardware access.
 *
 * The runner extracts the function and its demand test into
 * fence_lockup_source.inc. Each case gives the two admission results, the
 * delayed interrupt flag and the fences that the ring owes. A case passes when
 * the check queues itself again, or wakes the waiters, exactly as stated.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint64_t u64;
typedef struct { u64 v; } atomic64_t;
#define atomic64_read(p) ((p)->v)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, y) ((x) = (y))
#define container_of(p, type, member) \
	((type *)((char *)(p) - offsetof(type, member)))

#define EIO 5
#define EBUSY 16
#define ESHUTDOWN 108
#define EHOSTDOWN 112

struct work_struct { int unused; };
struct delayed_work { struct work_struct work; };
struct radeon_ring { int unused; };
struct radeon_device;
struct radeon_fence_driver {
	struct radeon_device *rdev;
	u64 sync_seq[1];
	atomic64_t last_seq;
	bool delayed_irq;
	struct delayed_work lockup_work;
};
struct radeon_device {
	struct { int lock; bool installed; } irq;
	struct radeon_fence_driver fence_drv[1];
	struct radeon_ring ring[1];
	void *dev;
	int fence_queue;
	bool in_reset, gpu_parked, needs_reset;
	bool rs4xx;
	int trylock_result, access_result;
	int locks, accesses, queued, woken;
};

#define spin_lock_irqsave(l, f) do { (f) = 0; ++*(l); } while (0)
#define spin_unlock_irqrestore(l, f) do { (void)(f); --*(l); } while (0)
#define dev_warn(dev, ...) do { (void)(dev); } while (0)
#define wake_up_all(q) (++*(q))

static bool radeon_rs4xx_hardware_target(struct radeon_device *rdev)
{
	return rdev->rs4xx;
}
static int radeon_device_trylock_hardware(struct radeon_device *rdev)
{
	if (!rdev->trylock_result)
		rdev->locks++;
	return rdev->trylock_result;
}
static void radeon_device_unlock_hardware(struct radeon_device *rdev)
{
	rdev->locks--;
}
static int radeon_rs4xx_hardware_access_begin(struct radeon_device *rdev)
{
	if (!rdev->access_result)
		rdev->accesses++;
	return rdev->access_result;
}
static void radeon_rs4xx_hardware_access_end(struct radeon_device *rdev)
{
	rdev->accesses--;
}
static void radeon_fence_schedule_check(struct radeon_device *rdev, int ring)
{
	(void)ring;
	rdev->queued++;
}
static void radeon_irq_set(struct radeon_device *rdev) { (void)rdev; }
static int radeon_fence_rs4xx_terminal_error(struct radeon_device *rdev)
{
	return rdev->gpu_parked ? -EIO : 0;
}
/* The hardware stands still: no activity, and the ring counts as hung. */
static bool radeon_fence_activity(struct radeon_device *rdev, int ring)
{
	if (atomic64_read(&rdev->fence_drv[ring].last_seq) <
	    rdev->fence_drv[ring].sync_seq[ring])
		radeon_fence_schedule_check(rdev, ring);
	return false;
}
static bool radeon_ring_is_lockup(struct radeon_device *rdev, int ring,
				  struct radeon_ring *r)
{
	(void)r;
	return atomic64_read(&rdev->fence_drv[ring].last_seq) <
	       rdev->fence_drv[ring].sync_seq[ring];
}

#include "fence_lockup_source.inc"

struct check_case {
	const char *name;
	bool rs4xx;
	int trylock, access;
	bool delayed;
	u64 emitted;
	int queued, woken;
};

static const struct check_case cases[] = {
	{ "busy lock, outstanding fence", false, -EBUSY, 0, false, 1, 1, 0 },
	{ "busy lock on RS4xx, outstanding fence", true, -EBUSY, 0, false, 1, 1, 0 },
	{ "busy access on RS4xx, outstanding fence", true, 0, -EBUSY, false, 1, 1, 0 },
	{ "suspended RS4xx, outstanding fence", true, -EHOSTDOWN, 0, false, 1, 1, 0 },
	{ "control: busy lock, delayed interrupt", false, -EBUSY, 0, true, 0, 1, 0 },
	{ "control: busy access, delayed interrupt", true, 0, -EBUSY, true, 0, 1, 0 },
	{ "control: busy lock, idle ring", false, -EBUSY, 0, false, 0, 0, 0 },
	{ "control: suspended RS4xx, idle ring", true, -EHOSTDOWN, 0, false, 0, 0, 0 },
	{ "control: parked RS4xx, outstanding fence", true, -EIO, 0, false, 1, 0, 1 },
	{ "control: shutdown at access, outstanding fence", true, 0, -ESHUTDOWN, false, 1, 0, 1 },
	{ "control: hung ring with access", false, 0, 0, false, 1, 1, 1 },
};

int main(void)
{
	int failures = 0;

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		const struct check_case *c = &cases[i];
		struct radeon_device rdev;
		bool hung = !c->trylock && !c->access && c->emitted;
		bool pass;

		memset(&rdev, 0, sizeof(rdev));
		rdev.rs4xx = c->rs4xx;
		rdev.trylock_result = c->trylock;
		rdev.access_result = c->access;
		rdev.fence_drv[0].rdev = &rdev;
		rdev.fence_drv[0].delayed_irq = c->delayed;
		rdev.fence_drv[0].sync_seq[0] = c->emitted;
		radeon_fence_check_lockup(&rdev.fence_drv[0].lockup_work.work);

		pass = rdev.queued == c->queued && rdev.fence_queue == c->woken &&
		       rdev.needs_reset == hung && !rdev.locks &&
		       !rdev.accesses && !rdev.irq.lock;
		printf("%s: %s: queued %d of %d, woken %d of %d\n",
		       pass ? "PASS" : "FAIL", c->name, rdev.queued, c->queued,
		       rdev.fence_queue, c->woken);
		failures += !pass;
	}
	return failures != 0;
}
