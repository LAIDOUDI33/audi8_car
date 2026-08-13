'use client';

/**
 * Notification System Component - Phase 1 Feature
 * 
 * Provides toast notifications and activity feed:
 * - Real-time scan completion alerts
 * - Vulnerability discovery notifications
 * - System status updates
 * - Activity history
 */

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import {
  Bell,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Info,
  Zap,
  Shield,
  Bug,
  Clock,
  Trash2,
  Settings,
  X,
  ExternalLink,
} from 'lucide-react';

// Types
export interface Notification {
  id: string;
  type: 'success' | 'error' | 'warning' | 'info' | 'vuln' | 'scan';
  title: string;
  message: string;
  timestamp: Date;
  read: boolean;
  actionUrl?: string;
  actionLabel?: string;
  metadata?: Record<string, any>;
}

// Notification config
const NOTIFICATION_CONFIG = {
  success: { icon: CheckCircle2, color: 'text-green-500', bgClass: 'bg-green-500' },
  error: { icon: XCircle, color: 'text-red-500', bgClass: 'bg-red-500' },
  warning: { icon: AlertTriangle, color: 'text-yellow-500', bgClass: 'bg-yellow-500' },
  info: { icon: Info, color: 'text-blue-500', bgClass: 'bg-blue-500' },
  vuln: { icon: Bug, color: 'text-orange-500', bgClass: 'bg-orange-500' },
  scan: { icon: Shield, color: 'text-purple-500', bgClass: 'bg-purple-500' },
};

// Global notification state (simple implementation)
let globalNotifications: Notification[] = [];
let listeners: Array<() => void> = [];

function subscribe(listener: () => void) {
  listeners.push(listener);
  return () => {
    listeners = listeners.filter(l => l !== listener);
  };
}

function notify(notification: Omit<Notification, 'id' | 'timestamp' | 'read'>) {
  const newNotification: Notification = {
    ...notification,
    id: `notif-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
    timestamp: new Date(),
    read: false,
  };
  
  // Keep only last 100 notifications
  globalNotifications = [newNotification, ...globalNotifications].slice(0, 100);
  listeners.forEach(l => l());
  
  return newNotification;
}

export function showNotification(notification: Omit<Notification, 'id' | 'timestamp' | 'read'>) {
  return notify(notification);
}

// Predefined notification helpers
export const notifications = {
  scanComplete: (scanName: string, vulnCount: number) => 
    notify({ type: 'success', title: 'Scan Complete', message: `${scanName} finished. Found ${vulnCount} vulnerabilities.` }),
  
  scanFailed: (scanName: string, error: string) =>
    notify({ type: 'error', title: 'Scan Failed', message: `${scanName} failed: ${error}` }),
  
  vulnerabilityFound: (vulnTitle: string, severity: string, asset: string) =>
    notify({ type: 'vuln', title: `${severity} Vulnerability`, message: `${vulnTitle} on ${asset}` }),
  
  criticalVuln: (vulnTitle: string, asset: string) =>
    notify({ type: 'warning', title: 'Critical Vulnerability Found!', message: `${vulnTitle} on ${asset}`, actionLabel: 'View Details' }),
  
  serviceDown: (serviceName: string) =>
    notify({ type: 'error', title: 'Service Down', message: `${serviceName} is not responding` }),
  
  serviceUp: (serviceName: string) =>
    notify({ type: 'success', title: 'Service Restored', message: `${serviceName} is back online` }),
  
  info: (title: string, message: string) =>
    notify({ type: 'info', title, message }),
};

// Format time ago
function timeAgo(date: Date): string {
  const now = new Date();
  const seconds = Math.floor((now.getTime() - date.getTime()) / 1000);
  
  if (seconds < 60) return 'Just now';
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

// Main Notification Panel Component
export function NotificationCenter() {
  const [notificationsList, setNotificationsList] = useState<Notification[]>([]);
  const [isOpen, setIsOpen] = useState(false);
  const [filter, setFilter] = useState<'all' | 'unread'>('all');

  useEffect(() => {
    return subscribe(() => {
      setNotificationsList([...globalNotifications]);
    });
  }, []);

  const unreadCount = notificationsList.filter(n => !n.read).length;

  const filteredNotifications = filter === 'unread'
    ? notificationsList.filter(n => !n.read)
    : notificationsList;

  const markAsRead = (id: string) => {
    const notif = globalNotifications.find(n => n.id === id);
    if (notif) notif.read = true;
    setNotificationsList([...globalNotifications]);
  };

  const markAllRead = () => {
    globalNotifications.forEach(n => n.read = true);
    setNotificationsList([...globalNotifications]);
  };

  const clearAll = () => {
    globalNotifications = [];
    setNotificationsList([]);
  };

  return (
    <>
      {/* Trigger Button */}
      <Button
        variant="ghost"
        size="icon"
        className="relative"
        onClick={() => setIsOpen(!isOpen)}
      >
        <Bell className="h-5 w-5" />
        {unreadCount > 0 && (
          <span className="absolute -top-1 -right-1 h-5 w-5 rounded-full bg-destructive text-destructive-foreground text-xs flex items-center justify-center">
            {unreadCount > 9 ? '9+' : unreadCount}
          </span>
        )}
      </Button>

      {/* Notification Panel */}
      {isOpen && (
        <div className="absolute right-0 top-full mt-2 w-96 max-h-[500px] bg-background border rounded-lg shadow-xl z-50 overflow-hidden">
          {/* Header */}
          <div className="flex items-center justify-between p-4 border-b">
            <div className="flex items-center gap-2">
              <Bell className="h-5 w-5" />
              <h3 className="font-semibold">Notifications</h3>
              {unreadCount > 0 && (
                <Badge variant="destructive" className="text-xs px-1.5 py-0">
                  {unreadCount} new
                </Badge>
              )}
            </div>
            
            <div className="flex items-center gap-1">
              <Button
                variant="ghost"
                size="sm"
                onClick={markAllRead}
                disabled={unreadCount === 0}
                className="text-xs h-8"
              >
                Mark all read
              </Button>
              <Button
                variant="ghost"
                size="icon"
                className="h-8 w-8"
                onClick={() => setIsOpen(false)}
              >
                <X className="h-4 w-4" />
              </Button>
            </div>
          </div>

          {/* Filters */}
          <div className="flex gap-2 p-3 border-b">
            <Button
              size="sm"
              variant={filter === 'all' ? 'default' : 'outline'}
              onClick={() => setFilter('all')}
              className="flex-1 text-xs"
            >
              All ({notificationsList.length})
            </Button>
            <Button
              size="sm"
              variant={filter === 'unread' ? 'default' : 'outline'}
              onClick={() => setFilter('unread')}
              className="flex-1 text-xs"
            >
              Unread ({unreadCount})
            </Button>
          </div>

          {/* Notifications List */}
          <ScrollArea className="max-h-[350px]">
            {filteredNotifications.length === 0 ? (
              <div className="flex flex-col items-center justify-center py-12 text-center px-4">
                <Bell className="h-12 w-12 text-muted-foreground mb-3" />
                <p className="text-sm text-muted-foreground">
                  {filter === 'unread' ? 'No unread notifications' : 'No notifications yet'}
                </p>
              </div>
            ) : (
              <div className="divide-y">
                {filteredNotifications.map((notif) => {
                  const config = NOTIFICATION_CONFIG[notif.type];
                  const Icon = config.icon;
                  
                  return (
                    <div
                      key={notif.id}
                      className={`p-4 hover:bg-secondary/50 transition-colors cursor-pointer ${
                        !notif.read ? 'bg-primary/5' : ''
                      }`}
                      onClick={() => markAsRead(notif.id)}
                    >
                      <div className="flex gap-3">
                        <div className={`mt-0.5 h-8 w-8 rounded-full flex items-center justify-center ${config.bgClass}/10`}>
                          <Icon className={`h-4 w-4 ${config.color}`} />
                        </div>
                        
                        <div className="flex-1 min-w-0">
                          <div className="flex items-start justify-between gap-2">
                            <p className={`font-medium text-sm ${!notif.read ? '' : 'font-normal'}`}>
                              {notif.title}
                            </p>
                            {!notif.read && (
                              <div className="h-2 w-2 rounded-full bg-primary shrink-0 mt-2" />
                            )}
                          </div>
                          
                          <p className="text-xs text-muted-foreground mt-0.5 line-clamp-2">
                            {notif.message}
                          </p>
                          
                          <div className="flex items-center justify-between mt-2">
                            <span className="text-xs text-muted-foreground">
                              {timeAgo(notif.timestamp)}
                            </span>
                            
                            {notif.actionLabel && (
                              <Button
                                variant="ghost"
                                size="sm"
                                className="text-xs h-6 px-2"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  if (notif.actionUrl) window.open(notif.actionUrl, '_blank');
                                }}
                              >
                                <ExternalLink className="h-3 w-3 mr-1" />
                                {notif.actionLabel}
                              </Button>
                            )}
                          </div>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </ScrollArea>

          {/* Footer */}
          {notificationsList.length > 0 && (
            <div className="p-3 border-t">
              <Button
                variant="ghost"
                size="sm"
                onClick={clearAll}
                className="w-full text-destructive hover:text-destructive"
              >
                <Trash2 className="h-4 w-4 mr-1" />
                Clear All
              </Button>
            </div>
          )}
        </div>
      )}
    </>
  );
}

// Activity Feed Component (for dashboard)
export function ActivityFeed() {
  const [activities, setActivities] = useState<Notification[]>([]);

  useEffect(() => {
    return subscribe(() => {
      setActivities([...globalNotifications].slice(0, 20));
    });
  }, []);

  if (activities.length === 0) {
    return (
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base flex items-center gap-2">
            <Clock className="h-4 w-4" />
            Recent Activity
          </CardTitle>
        </CardHeader>
        <CardContent>
          <p className="text-sm text-muted-foreground text-center py-6">
            No recent activity
          </p>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="text-base flex items-center gap-2">
          <Clock className="h-4 w-4" />
          Recent Activity
        </CardTitle>
      </CardHeader>
      <CardContent className="p-0">
        <ScrollArea className="max-h-[400px]">
          <div className="divide-y">
            {activities.slice(0, 15).map((activity) => {
              const config = NOTIFICATION_CONFIG[activity.type];
              const Icon = config.icon;
              
              return (
                <div key={activity.id} className="px-4 py-3 hover:bg-secondary/30 transition-colors">
                  <div className="flex gap-3">
                    <div className={`h-7 w-7 rounded-full flex items-center justify-center shrink-0 ${config.bgClass}/10`}>
                      <Icon className={`h-3.5 w-3.5 ${config.color}`} />
                    </div>
                    
                    <div className="flex-1 min-w-0">
                      <p className="text-sm font-medium truncate">{activity.title}</p>
                      <p className="text-xs text-muted-foreground line-clamp-1">{activity.message}</p>
                    </div>
                    
                    <span className="text-xs text-muted-foreground shrink-0">
                      {timeAgo(activity.timestamp)}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </ScrollArea>
      </CardContent>
    </Card>
  );
}

export default NotificationCenter;
