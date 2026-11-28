#pragma once

#include "AppState.h"

#include <QObject>
#include <QThreadPool>
#include <QTimer>

// Reads the state with the Rust library, off the main thread.
class Backend : public QObject
{
    Q_OBJECT

public:
    explicit Backend(QObject *parent = nullptr);
    ~Backend() override;

    // Reads the state now and from then on periodically.
    void start();

public slots:
    void refresh();

signals:
    void stateChanged(const AppState &state);
    void failed();

private:
    void finish(const QByteArray &json);

    QThreadPool m_pool;
    QTimer m_timer;
    bool m_busy = false;
};
