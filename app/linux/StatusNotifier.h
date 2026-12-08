#pragma once

#include <QIcon>
#include <QObject>
#include <QPoint>
#include <QString>

// The tray icon, published by the app itself as a StatusNotifierItem, the
// D-Bus protocol of Plasma's tray and of GNOME's tray extension.
//
// Qt's own, on Plasma, always comes with the system's menu, which takes the
// right button: the app never hears of that click. This one has no menu, so
// the tray tells the app of both clicks and where they were, and lets it
// bring a window forward (Wayland's activation token).
class StatusNotifier : public QObject
{
    Q_OBJECT

public:
    explicit StatusNotifier(QObject *parent = nullptr);
    ~StatusNotifier() override;

    // whether a tray is there to show it
    static bool isAvailable();

    // publishes it, and again whenever the tray comes back
    void show();
    void setIcon(const QIcon &icon);
    void setToolTip(const QString &title, const QString &text);
    // the tray shows it even when the user hid it among the others
    void setNeedsAttention(bool needs);

signals:
    // `at`: where the click was, in global coordinates
    void clicked(QPoint at);
    void rightClicked(QPoint at);

private:
    friend class StatusNotifierAdaptor;
    void registerWithTray();

    class Data;
    Data *d;
};
