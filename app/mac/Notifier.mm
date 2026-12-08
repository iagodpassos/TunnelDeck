#include "Notifier.h"

#include <QPointer>

#import <Foundation/Foundation.h>
#import <UserNotifications/UserNotifications.h>

// Hears the clicks on our notifications, and lets them show while the app
// is in front.
@interface TDNotifierDelegate : NSObject <UNUserNotificationCenterDelegate>
@property(nonatomic) QPointer<Notifier> owner;
@end

@implementation TDNotifierDelegate

- (void)userNotificationCenter:(UNUserNotificationCenter *)center
       willPresentNotification:(UNNotification *)notification
         withCompletionHandler:(void (^)(UNNotificationPresentationOptions))completionHandler
{
    completionHandler(UNNotificationPresentationOptionBanner | UNNotificationPresentationOptionList
                      | UNNotificationPresentationOptionSound);
}

- (void)userNotificationCenter:(UNUserNotificationCenter *)center
    didReceiveNotificationResponse:(UNNotificationResponse *)response
             withCompletionHandler:(void (^)(void))completionHandler
{
    NSDictionary *info = response.notification.request.content.userInfo;
    const QString key = QString::fromNSString(info[@"key"] ?: @"");
    const QString profile = QString::fromNSString(info[@"profile"] ?: @"");
    const int action = [info[@"action"] intValue];
    QPointer<Notifier> owner = self.owner;
    // the center calls from a thread of its own
    QMetaObject::invokeMethod(
        owner.data(),
        [owner, key, profile, action] {
            if (owner)
                emit owner->clicked(key, profile, action);
        },
        Qt::QueuedConnection);
    completionHandler();
}

@end

namespace {

// The notification center only serves an app bundle; a plain binary (the
// tests) would make it throw.
bool hasCenter()
{
    NSBundle *bundle = NSBundle.mainBundle;
    return bundle.bundleIdentifier.length > 0 && [bundle.bundlePath hasSuffix:@".app"];
}

} // namespace

Notifier::Notifier(QObject *parent)
    : QObject(parent)
{
    if (!hasCenter())
        return;
    TDNotifierDelegate *delegate = [TDNotifierDelegate new];
    delegate.owner = this;
    UNUserNotificationCenter.currentNotificationCenter.delegate = delegate;
    m_native = (__bridge_retained void *)delegate;
}

Notifier::~Notifier()
{
    if (!m_native)
        return;
    UNUserNotificationCenter.currentNotificationCenter.delegate = nil;
    TDNotifierDelegate *delegate = (__bridge_transfer TDNotifierDelegate *)m_native;
    delegate.owner = nullptr;
}

void Notifier::post(const Notice &notice)
{
    m_last = notice;
    if (!m_native) {
        emit fallback(notice.title, notice.body);
        return;
    }
    UNMutableNotificationContent *content = [UNMutableNotificationContent new];
    content.title = notice.title.toNSString();
    content.body = notice.body.toNSString();
    // what was asked for is no news to hear
    if (notice.kind != Notice::Kind::Activity)
        content.sound = UNNotificationSound.defaultSound;
    content.threadIdentifier = notice.profileId.toNSString();
    content.userInfo = @{
        @"key" : notice.key.toNSString(),
        @"profile" : notice.profileId.toNSString(),
        @"action" : @(int(notice.action)),
    };
    UNNotificationRequest *request = [UNNotificationRequest requestWithIdentifier:notice.id.toNSString()
                                                                          content:content
                                                                          trigger:nil];
    UNUserNotificationCenter *center = UNUserNotificationCenter.currentNotificationCenter;
    // asked once; macOS remembers the answer
    [center requestAuthorizationWithOptions:UNAuthorizationOptionAlert | UNAuthorizationOptionSound
                          completionHandler:^(BOOL granted, NSError *) {
                              if (granted)
                                  [center addNotificationRequest:request withCompletionHandler:nil];
                          }];
}

void Notifier::withdraw(const QStringList &ids)
{
    if (!m_native || ids.isEmpty())
        return;
    NSMutableArray<NSString *> *list = [NSMutableArray array];
    for (const QString &id : ids)
        [list addObject:id.toNSString()];
    [UNUserNotificationCenter.currentNotificationCenter removeDeliveredNotificationsWithIdentifiers:list];
}

void Notifier::apply(const Notices::Changes &changes)
{
    withdraw(changes.withdrawn);
    for (const Notice &n : changes.posted)
        post(n);
}

void Notifier::fallbackClicked()
{
    if (!m_last.key.isEmpty())
        emit clicked(m_last.key, m_last.profileId, int(m_last.action));
}
