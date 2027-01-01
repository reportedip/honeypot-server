<?php

/**
 * End of the content column, site footer and settings (Olivero).
 *
 * Variables in: everything from setup.php, $currentPath, $isFront
 */
?>
  </div></div></div>
            </main>
          </div>
        </div>
      </div>
    </div>

    <footer class="site-footer">
      <div class="site-footer__inner container">
  <div class="region region--footer-bottom grid-full layout--pass--content-medium">
<div id="block-olivero-powered" class="block block-system block-system-powered-by-block">
  <span><?php echo $t('Powered by', 'Powered by'); ?> <a href="https://www.drupal.org">Drupal</a></span>
</div>
  </div>
      </div>
    </footer>
  </div>
</div>

  </div>

    <script type="application/json" data-drupal-selector="drupal-settings-json"><?php echo $settings($currentPath, false, $isFront); ?></script>
  </body>
</html>
